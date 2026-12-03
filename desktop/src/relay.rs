//! One WebSocket to the daemon's event stream over the Unix socket, with reconnects.
//!
//! The desktop shell owns it (not the page): the tray and the notifications need the stream even when the window is
//! hidden. Every message is passed to `sink`; the window gets the same messages as Tauri events.

use std::future::Future;
use std::path::Path;
use std::time::Duration;

use futures_util::StreamExt;
use serde_json::Value;
use tokio::net::UnixStream;
use tokio_tungstenite::tungstenite::Message;

#[derive(Debug, PartialEq)]
pub enum Item {
    Connected,
    Message(Value),
    Closed,
}

const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(5);

/// Connect once and pump messages until the stream ends. Returns true if the connection was established.
pub async fn session<F, Fut>(sock: &Path, sink: &F) -> bool
where
    F: Fn(Item) -> Fut,
    Fut: Future<Output = ()>,
{
    let Ok(stream) = UnixStream::connect(sock).await else {
        return false;
    };
    let Ok((mut ws, _)) =
        tokio_tungstenite::client_async("ws://localhost/api/v1/events", stream).await
    else {
        return false;
    };
    sink(Item::Connected).await;
    while let Some(Ok(msg)) = ws.next().await {
        if let Message::Text(t) = msg {
            if let Ok(v) = serde_json::from_str::<Value>(t.as_str()) {
                sink(Item::Message(v)).await;
            }
        }
    }
    sink(Item::Closed).await;
    true
}

/// Reconnect forever (1 s, then up to 5 s between attempts). `Closed` is also reported when the service was never up,
/// so the tray shows "not reachable" at start.
pub async fn run<F, Fut>(sock: &Path, sink: F)
where
    F: Fn(Item) -> Fut,
    Fut: Future<Output = ()>,
{
    let mut wait = RETRY_MIN;
    loop {
        if session(sock, &sink).await {
            wait = RETRY_MIN;
        } else {
            sink(Item::Closed).await;
            wait = (wait * 2).min(RETRY_MAX);
        }
        tokio::time::sleep(wait).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::SinkExt;
    use std::sync::{Arc, Mutex};
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn relays_messages_in_order_and_reports_the_end() {
        let dir = std::env::temp_dir().join(format!("gzg-relay-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("api.sock");
        let l = UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(s).await.unwrap();
            for m in [
                r#"{"type":"hello"}"#,
                "not json",
                r#"{"type":"status","data":{"a":1}}"#,
            ] {
                ws.send(Message::text(m)).await.unwrap();
            }
            ws.close(None).await.unwrap();
        });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let seen = seen.clone();
            move |i: Item| {
                let seen = seen.clone();
                async move { seen.lock().unwrap().push(i) }
            }
        };
        assert!(session(&sock, &sink).await);
        server.await.unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 4, "{seen:?}"); // the malformed frame is skipped, not fatal
        assert_eq!(seen[0], Item::Connected);
        assert_eq!(seen[1], Item::Message(serde_json::json!({"type": "hello"})));
        assert_eq!(
            seen[2],
            Item::Message(serde_json::json!({"type": "status", "data": {"a": 1}}))
        );
        assert_eq!(seen[3], Item::Closed);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_absent_service_is_not_an_established_session() {
        let sock = std::env::temp_dir().join("gzg-relay-absent.sock");
        let _ = std::fs::remove_file(&sock);
        let sink = |_: Item| async {};
        assert!(!session(&sock, &sink).await);
    }
}
