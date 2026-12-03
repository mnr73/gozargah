//! "Start at login" the XDG way: a `.desktop` file in `$XDG_CONFIG_HOME/autostart` (default `~/.config/autostart`).
//! The entry starts the app hidden, so the user only gets the tray icon.

use std::path::{Path, PathBuf};

pub const FILE: &str = "gozargah.desktop";

pub fn dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("autostart"))
}

/// Quote an `Exec` argument as the Desktop Entry spec asks: double quotes, with `"`, `` ` ``, `$` and `\` escaped.
pub fn quote_exec(arg: &str) -> String {
    if arg
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-+".contains(c))
    {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    for c in arg.chars() {
        if "\"`$\\".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

pub fn entry(exe: &Path) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=Gozargah\nComment=Per-app proxy routing and leak protection\nExec={} --hidden\nIcon=gozargah\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
        quote_exec(&exe.to_string_lossy())
    )
}

pub fn is_enabled(dir: &Path) -> bool {
    dir.join(FILE).is_file()
}

pub fn set(dir: &Path, exe: &Path, enabled: bool) -> std::io::Result<()> {
    let file = dir.join(FILE);
    if enabled {
        std::fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(".{FILE}.{}.tmp", std::process::id()));
        std::fs::write(&tmp, entry(exe))?;
        std::fs::rename(tmp, file)
    } else {
        match std::fs::remove_file(file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_only_when_needed() {
        assert_eq!(quote_exec("/usr/bin/gozargah"), "/usr/bin/gozargah");
        assert_eq!(quote_exec("/opt/my app/gz"), "\"/opt/my app/gz\"");
        assert_eq!(quote_exec("/a/$b`c\"d\\e"), "\"/a/\\$b\\`c\\\"d\\\\e\"");
    }

    #[test]
    fn writes_reads_and_removes_the_entry() {
        let d = std::env::temp_dir().join(format!("gzg-autostart-{}", std::process::id()));
        let dir = d.join("autostart");
        assert!(!is_enabled(&dir));
        set(&dir, Path::new("/usr/bin/gozargah"), true).unwrap();
        assert!(is_enabled(&dir));
        let text = std::fs::read_to_string(dir.join(FILE)).unwrap();
        assert!(
            text.contains("Exec=/usr/bin/gozargah --hidden\n")
                && text.starts_with("[Desktop Entry]\n"),
            "{text}"
        );
        set(&dir, Path::new("/usr/bin/gozargah"), true).unwrap(); // idempotent
        set(&dir, Path::new("/x"), false).unwrap();
        assert!(!is_enabled(&dir));
        set(&dir, Path::new("/x"), false).unwrap(); // removing twice is fine
        let _ = std::fs::remove_dir_all(d);
    }
}
