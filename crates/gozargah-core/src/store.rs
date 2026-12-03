//! Config persistence: one JSON file, atomic writes, and the rule "never overwrite a file we failed to read".
//! (JSON instead of SQLite on purpose: the config is small, human-readable and diffable like the owner's other
//! apps; the connection history is in memory only. SQLite can come later if history must survive restarts.)

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::model::{Config, ValidationError};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("io error on {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path} is not valid JSON: {msg}")]
    Parse { path: PathBuf, msg: String },
    #[error("invalid config: {0}")]
    Invalid(#[from] ValidationError),
}

pub struct Store {
    path: PathBuf,
}

pub enum Loaded {
    /// File existed and was valid.
    Existing(Config),
    /// No file yet: defaults, NOT written until the first explicit save.
    Fresh(Config),
}

impl Loaded {
    pub fn into_config(self) -> Config {
        match self {
            Loaded::Existing(c) | Loaded::Fresh(c) => c,
        }
    }
}

impl Store {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A broken file is an error the caller must surface; we never replace it with defaults.
    pub fn load(&self) -> Result<Loaded, StoreError> {
        match fs::read_to_string(&self.path) {
            Ok(text) => {
                let cfg: Config = serde_json::from_str(&text).map_err(|e| StoreError::Parse {
                    path: self.path.clone(),
                    msg: e.to_string(),
                })?;
                let cfg = cfg.normalize();
                cfg.validate()?;
                Ok(Loaded::Existing(cfg))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(Loaded::Fresh(Config::default()))
            }
            Err(e) => Err(StoreError::Io {
                path: self.path.clone(),
                source: e,
            }),
        }
    }

    /// Validate, write to a temp file in the same directory, fsync, rename. A crash leaves the old file intact.
    pub fn save(&self, cfg: &Config) -> Result<(), StoreError> {
        cfg.validate()?;
        let io = |source| StoreError::Io {
            path: self.path.clone(),
            source,
        };
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir).map_err(io)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut text = serde_json::to_string_pretty(cfg).expect("config serializes");
        text.push('\n');
        {
            let mut f = fs::File::create(&tmp).map_err(io)?;
            f.write_all(text.as_bytes()).map_err(io)?;
            f.sync_all().map_err(io)?;
        }
        fs::rename(&tmp, &self.path).map_err(io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Action;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("gozargah-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn missing_file_gives_fresh_defaults_without_writing() {
        let d = dir("fresh");
        let s = Store::new(d.join("config.json"));
        assert!(matches!(s.load().unwrap(), Loaded::Fresh(_)));
        assert!(!d.join("config.json").exists());
    }

    #[test]
    fn save_then_load_round_trips() {
        let d = dir("rt");
        let s = Store::new(d.join("sub/config.json"));
        let mut c = Config::default();
        c.profiles[0].default_action = Action::Block;
        s.save(&c).unwrap();
        assert!(!d.join("sub/config.json.tmp").exists());
        match s.load().unwrap() {
            Loaded::Existing(back) => assert_eq!(back, c),
            _ => panic!("expected existing"),
        }
    }

    #[test]
    fn broken_file_is_an_error_and_is_left_untouched() {
        let d = dir("broken");
        let p = d.join("config.json");
        fs::write(&p, "{ not json").unwrap();
        let s = Store::new(&p);
        assert!(matches!(s.load(), Err(StoreError::Parse { .. })));
        assert_eq!(fs::read_to_string(&p).unwrap(), "{ not json");
    }

    #[test]
    fn invalid_config_is_refused_on_save_and_load() {
        let d = dir("invalid");
        let s = Store::new(d.join("config.json"));
        let c = Config {
            active_profile: "ghost".into(),
            ..Config::default()
        };
        assert!(matches!(s.save(&c), Err(StoreError::Invalid(_))));
        assert!(!d.join("config.json").exists());
        fs::write(
            d.join("config.json"),
            r#"{"schema":1,"profiles":[],"active_profile":"x"}"#,
        )
        .unwrap();
        assert!(matches!(s.load(), Err(StoreError::Invalid(_))));
    }
}
