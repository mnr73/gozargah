//! TLS for the remote listener (rustls). Either the user's certificate, or a self-signed one generated once and
//! kept next to the config (key mode 0600). The SHA-256 fingerprint is logged so the user can verify it on first
//! connection (trust on first use).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use ring::digest;
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

pub struct Material {
    pub config: Arc<ServerConfig>,
    pub fingerprint: String,
    pub cert_path: PathBuf,
    pub generated: bool,
}

pub fn fingerprint(der: &[u8]) -> String {
    digest::digest(&digest::SHA256, der)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn write_private(path: &Path, data: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data.as_bytes())?;
    Ok(())
}

/// Load `cert`/`key` when both are given, otherwise reuse or create `<dir>/cert.pem` + `<dir>/key.pem`.
pub fn load(
    cert: Option<&Path>,
    key: Option<&Path>,
    dir: &Path,
    names: &[String],
) -> Result<Material> {
    let (cert_path, key_path, generated) = match (cert, key) {
        (Some(c), Some(k)) => (c.to_path_buf(), k.to_path_buf(), false),
        (None, None) => {
            let (c, k) = (dir.join("cert.pem"), dir.join("key.pem"));
            let mut generated = false;
            if !(c.exists() && k.exists()) {
                std::fs::create_dir_all(dir)?;
                let mut sans: Vec<String> = vec!["localhost".into(), "127.0.0.1".into()];
                sans.extend(names.iter().cloned());
                sans.sort();
                sans.dedup();
                let ck =
                    rcgen::generate_simple_self_signed(sans).context("generating certificate")?;
                std::fs::write(&c, ck.cert.pem())?;
                write_private(&k, &ck.key_pair.serialize_pem())?;
                generated = true;
            }
            (c, k, generated)
        }
        _ => return Err(anyhow!("give both a certificate and a key, or neither")),
    };
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cert_path)
        .with_context(|| format!("reading {}", cert_path.display()))?
        .collect::<Result<_, _>>()
        .with_context(|| format!("parsing {}", cert_path.display()))?;
    let first = certs
        .first()
        .ok_or_else(|| anyhow!("{} holds no certificate", cert_path.display()))?;
    let fp = fingerprint(first.as_ref());
    let key = PrivateKeyDer::from_pem_file(&key_path)
        .with_context(|| format!("reading {}", key_path.display()))?;
    let mut cfg =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("certificate and key do not match")?;
    // WebSocket upgrades are an HTTP/1.1 feature
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Material {
        config: Arc::new(cfg),
        fingerprint: fp,
        cert_path,
        generated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_once_with_a_private_key_and_reloads_the_same_certificate() {
        let d = std::env::temp_dir().join(format!("gzg-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = load(None, None, &d, &["gz.example".into()]).unwrap();
        assert!(a.generated && a.fingerprint.len() == 95);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(d.join("key.pem"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let b = load(None, None, &d, &[]).unwrap();
        assert!(!b.generated);
        assert_eq!(
            a.fingerprint, b.fingerprint,
            "the certificate is stable across restarts"
        );
        assert!(load(Some(&d.join("cert.pem")), None, &d, &[]).is_err());
    }
}
