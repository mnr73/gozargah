//! freedesktop desktop notifications over the session bus (org.freedesktop.Notifications), no helper program needed.

use std::collections::HashMap;

use zbus::blocking::Connection;
use zbus::zvariant::Value;

/// Fire and forget: a missing notification daemon must never take the shell down. Returns the error text for logging.
pub fn send(title: &str, body: &str, urgent: bool) -> Result<(), String> {
    let conn = Connection::session().map_err(|e| e.to_string())?;
    let mut hints: HashMap<&str, Value> = HashMap::new();
    hints.insert("urgency", Value::U8(if urgent { 2 } else { 1 }));
    hints.insert("desktop-entry", Value::from("gozargah"));
    conn.call_method(
        Some("org.freedesktop.Notifications"),
        "/org/freedesktop/Notifications",
        Some("org.freedesktop.Notifications"),
        "Notify",
        &(
            "Gozargah",
            0u32,
            if urgent {
                "dialog-warning"
            } else {
                "dialog-information"
            },
            title,
            body,
            Vec::<&str>::new(),
            hints,
            if urgent { 0i32 } else { 6000i32 }, // 0 = stays until dismissed
        ),
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}
