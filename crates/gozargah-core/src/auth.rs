//! Credentials for the HTTP API: one admin password (argon2id) and an optional TOTP second factor.
//! Stored in `auth.json` next to the config, mode 0600. Nothing here is ever returned by an API call except the
//! one-time TOTP secret at enrolment. The Unix socket needs no password (file permissions + SO_PEERCRED decide).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use data_encoding::BASE32_NOPAD;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

fn new_salt() -> SaltString {
    let mut b = [0u8; 16];
    SystemRandom::new().fill(&mut b).expect("system randomness");
    SaltString::encode_b64(&b).expect("16 bytes is a valid salt")
}

pub const MIN_PASSWORD_LEN: usize = 10;
const TOTP_STEP: u64 = 30;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("{0}")]
    Invalid(String),
    #[error("auth store: {0}")]
    Io(String),
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct AuthFile {
    /// PHC string (`$argon2id$...`).
    #[serde(default)]
    password_hash: Option<String>,
    /// Base32 secret. Present while enrolling and after confirmation.
    #[serde(default)]
    totp_secret: Option<String>,
    /// A secret is only enforced once the user proved they can generate codes.
    #[serde(default)]
    totp_confirmed: bool,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct AuthInfo {
    pub password_set: bool,
    pub totp_enabled: bool,
    pub totp_pending: bool,
}

struct Inner {
    file: AuthFile,
    /// Highest TOTP time step already accepted: a code cannot be used twice.
    last_step: u64,
}

pub struct AuthStore {
    path: PathBuf,
    inner: Mutex<Inner>,
}

impl AuthStore {
    /// A missing file means "no credentials yet". A file that exists but cannot be parsed is an error: it is never
    /// replaced silently (that would reset the password).
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        let path = path.into();
        let file = match std::fs::read_to_string(&path) {
            Ok(t) => serde_json::from_str(&t)
                .map_err(|e| AuthError::Io(format!("{} is corrupt: {e}", path.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => AuthFile::default(),
            Err(e) => return Err(AuthError::Io(format!("{}: {e}", path.display()))),
        };
        Ok(Self {
            path,
            inner: Mutex::new(Inner { file, last_step: 0 }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn info(&self) -> AuthInfo {
        let g = self.inner.lock().unwrap();
        AuthInfo {
            password_set: g.file.password_hash.is_some(),
            totp_enabled: g.file.totp_secret.is_some() && g.file.totp_confirmed,
            totp_pending: g.file.totp_secret.is_some() && !g.file.totp_confirmed,
        }
    }

    fn save(&self, f: &AuthFile) -> Result<(), AuthError> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(d) = self.path.parent() {
            std::fs::create_dir_all(d).map_err(|e| AuthError::Io(e.to_string()))?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true).mode(0o600);
        let mut fh = o.open(&tmp).map_err(|e| AuthError::Io(e.to_string()))?;
        fh.write_all(serde_json::to_string_pretty(f).unwrap().as_bytes())
            .and_then(|_| fh.sync_all())
            .map_err(|e| AuthError::Io(e.to_string()))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| AuthError::Io(e.to_string()))
    }

    pub fn set_password(&self, password: &str) -> Result<(), AuthError> {
        if password.chars().count() < MIN_PASSWORD_LEN {
            return Err(AuthError::Invalid(format!(
                "password must be at least {MIN_PASSWORD_LEN} characters"
            )));
        }
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &new_salt())
            .map_err(|e| AuthError::Io(e.to_string()))?
            .to_string();
        let mut g = self.inner.lock().unwrap();
        let mut next = g.file.clone();
        next.password_hash = Some(hash);
        self.save(&next)?;
        g.file = next;
        Ok(())
    }

    /// Constant-work check: with no password set it still burns the same time, so timing does not tell.
    pub fn verify_password(&self, password: &str) -> bool {
        let hash = self.inner.lock().unwrap().file.password_hash.clone();
        match hash {
            Some(h) => PasswordHash::new(&h)
                .map(|p| {
                    Argon2::default()
                        .verify_password(password.as_bytes(), &p)
                        .is_ok()
                })
                .unwrap_or(false),
            None => {
                let _ = Argon2::default().hash_password(password.as_bytes(), &new_salt());
                false
            }
        }
    }

    /// Start enrolment: returns (base32 secret, otpauth URI). Not enforced until `totp_confirm`.
    pub fn totp_enroll(&self, account: &str) -> Result<(String, String), AuthError> {
        let mut raw = [0u8; 20];
        SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| AuthError::Io("no randomness".into()))?;
        let secret = BASE32_NOPAD.encode(&raw);
        let mut g = self.inner.lock().unwrap();
        if g.file.totp_confirmed {
            return Err(AuthError::Invalid(
                "TOTP is already enabled; disable it first".into(),
            ));
        }
        let mut next = g.file.clone();
        next.totp_secret = Some(secret.clone());
        self.save(&next)?;
        g.file = next;
        let uri = format!(
            "otpauth://totp/Gozargah:{account}?secret={secret}&issuer=Gozargah&algorithm=SHA1&digits=6&period=30"
        );
        Ok((secret, uri))
    }

    pub fn totp_confirm(&self, code: &str, now_secs: u64) -> Result<(), AuthError> {
        let mut g = self.inner.lock().unwrap();
        let Some(secret) = g.file.totp_secret.clone() else {
            return Err(AuthError::Invalid("start enrolment first".into()));
        };
        let Some(step) = match_totp(&secret, code, now_secs) else {
            return Err(AuthError::Invalid("wrong code".into()));
        };
        let mut next = g.file.clone();
        next.totp_confirmed = true;
        self.save(&next)?;
        g.file = next;
        g.last_step = step;
        Ok(())
    }

    pub fn totp_disable(&self) -> Result<(), AuthError> {
        let mut g = self.inner.lock().unwrap();
        let mut next = g.file.clone();
        next.totp_secret = None;
        next.totp_confirmed = false;
        self.save(&next)?;
        g.file = next;
        Ok(())
    }

    /// True when TOTP is not enabled (nothing to check) or the code is valid and fresh.
    pub fn verify_totp(&self, code: Option<&str>, now_secs: u64) -> bool {
        let mut g = self.inner.lock().unwrap();
        let Some(secret) = g.file.totp_secret.clone().filter(|_| g.file.totp_confirmed) else {
            return true;
        };
        match code.and_then(|c| match_totp(&secret, c, now_secs)) {
            Some(step) if step > g.last_step => {
                g.last_step = step;
                true
            }
            _ => false,
        }
    }
}

/// RFC 6238 (HMAC-SHA1, 30 s, 6 digits). Returns the matching time step within +-1 step of `now`.
fn match_totp(secret_b32: &str, code: &str, now_secs: u64) -> Option<u64> {
    let code = code.trim().replace(' ', "");
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let key = BASE32_NOPAD.decode(secret_b32.as_bytes()).ok()?;
    let now = now_secs / TOTP_STEP;
    let mut found = None;
    for step in [now.saturating_sub(1), now, now + 1] {
        // evaluate every candidate so the time taken does not depend on which one matched
        let want = totp_at(&key, step);
        let diff = want
            .bytes()
            .zip(code.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff == 0 {
            found = Some(step);
        }
    }
    found
}

pub fn totp_at(key: &[u8], step: u64) -> String {
    let k = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let tag = hmac::sign(&k, &step.to_be_bytes());
    let h = tag.as_ref();
    let o = (h[19] & 0x0f) as usize;
    let bin = (u32::from(h[o] & 0x7f) << 24)
        | (u32::from(h[o + 1]) << 16)
        | (u32::from(h[o + 2]) << 8)
        | u32::from(h[o + 3]);
    format!("{:06}", bin % 1_000_000)
}

/// Random URL-safe token, 256 bits.
pub fn random_token() -> String {
    let mut b = [0u8; 32];
    SystemRandom::new().fill(&mut b).expect("system randomness");
    data_encoding::BASE64URL_NOPAD.encode(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(name: &str) -> AuthStore {
        let d = std::env::temp_dir().join(format!("gzg-auth-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        AuthStore::open(d.join("auth.json")).unwrap()
    }

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 appendix B, SHA-1 secret "12345678901234567890"; the 6-digit codes are the last 6 digits.
        let key = b"12345678901234567890";
        assert_eq!(totp_at(key, 59 / 30), "287082");
        assert_eq!(totp_at(key, 1111111109 / 30), "081804");
        assert_eq!(totp_at(key, 2000000000 / 30), "279037");
    }

    #[test]
    fn password_rules_and_verification() {
        let s = store("pw");
        assert!(!s.info().password_set);
        assert!(!s.verify_password("anything-at-all"));
        assert!(s.set_password("short").is_err());
        s.set_password("correct horse battery").unwrap();
        assert!(s.verify_password("correct horse battery"));
        assert!(!s.verify_password("correct horse batterz"));
        // persisted, hashed (never the clear text), and mode 0600
        let text = std::fs::read_to_string(s.path()).unwrap();
        assert!(text.contains("$argon2id$") && !text.contains("correct horse"));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(s.path()).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let again = AuthStore::open(s.path()).unwrap();
        assert!(again.verify_password("correct horse battery"));
    }

    #[test]
    fn totp_enrolment_is_enforced_only_after_confirmation_and_codes_are_single_use() {
        let s = store("totp");
        assert!(
            s.verify_totp(None, 1_000),
            "nothing enrolled: nothing to check"
        );
        let (secret, uri) = s.totp_enroll("admin").unwrap();
        assert!(uri.starts_with("otpauth://totp/Gozargah:admin?secret="));
        assert!(s.info().totp_pending && !s.info().totp_enabled);
        assert!(
            s.verify_totp(None, 1_000),
            "pending enrolment is not enforced yet"
        );
        let key = BASE32_NOPAD.decode(secret.as_bytes()).unwrap();
        let now = 1_700_000_000u64;
        assert!(s.totp_confirm("000000", now).is_err());
        s.totp_confirm(&totp_at(&key, now / 30), now).unwrap();
        assert!(s.info().totp_enabled);
        assert!(!s.verify_totp(None, now), "enabled: a code is required");
        assert!(!s.verify_totp(Some("123456"), now));
        // the code used for confirmation is burnt; the next step's code works once
        let next = totp_at(&key, now / 30 + 1);
        assert!(s.verify_totp(Some(&next), now + 30));
        assert!(!s.verify_totp(Some(&next), now + 30), "replay refused");
        // one step of clock skew is tolerated, five minutes is not
        let later = totp_at(&key, now / 30 + 3);
        assert!(!s.verify_totp(Some(&later), now));
        s.totp_disable().unwrap();
        assert!(s.verify_totp(None, now));
    }

    #[test]
    fn a_corrupt_file_is_an_error_not_a_reset() {
        let d = std::env::temp_dir().join(format!("gzg-auth-bad-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("auth.json"), "{ not json").unwrap();
        assert!(AuthStore::open(d.join("auth.json")).is_err());
        assert_eq!(
            std::fs::read_to_string(d.join("auth.json")).unwrap(),
            "{ not json"
        );
    }

    #[test]
    fn tokens_are_long_and_distinct() {
        let (a, b) = (random_token(), random_token());
        assert_eq!(a.len(), 43);
        assert_ne!(a, b);
    }
}
