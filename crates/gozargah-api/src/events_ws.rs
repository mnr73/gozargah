//! `GET /api/v1/events`: WebSocket with typed JSON messages.
//!
//! Client -> server: `{"op":"subscribe","channels":["connections","events","status","dns"]}` (also `?channels=a,b`
//! in the URL; the default is every channel), `{"op":"ping"}`.
//! Server -> client, every message has `type`:
//!   * `hello`        once: api version, channels, the current `dns_seq`
//!   * `status`       the full status object, sent when something about it changed (at most every 500 ms)
//!   * `connections`  `{opened:[ConnRecord], closed:[{id,bytes_up,bytes_down}]}` batched every 500 ms
//!   * `events`       `{items:[Event]}` for proxy-state / security / network / leak-test events, batched
//!   * `dns`          `{entries:[LogEntry]}` new resolver log entries, batched every 500 ms
//!   * `lagged`       `{missed: N}` the client was too slow and lost events: refetch with REST
//!   * `pong`
//!
//! A slow client never slows the daemon: the bus drops old events and we report it with `lagged`.

use std::collections::HashSet;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::Response;
use gozargah_core::events::Event;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast::error::RecvError;

use crate::ApiState;

const CHANNELS: [&str; 4] = ["connections", "events", "status", "dns"];
const BATCH: Duration = Duration::from_millis(500);
const MAX_ITEMS: usize = 500;

#[derive(Deserialize)]
pub struct WsQuery {
    channels: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ClientMsg {
    Subscribe { channels: Vec<String> },
    Ping,
}

fn parse_channels(list: impl Iterator<Item = String>) -> HashSet<String> {
    list.filter(|c| CHANNELS.contains(&c.as_str())).collect()
}

pub async fn upgrade(
    State(st): State<ApiState>,
    Query(q): Query<WsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    let chans = match q.channels {
        Some(s) => parse_channels(s.split(',').map(|c| c.trim().to_string())),
        None => CHANNELS.iter().map(|s| s.to_string()).collect(),
    };
    ws.max_message_size(16 * 1024)
        .on_upgrade(move |sock| run(st, sock, chans))
}

async fn send(sock: &mut WebSocket, v: Value) -> bool {
    sock.send(Message::Text(v.to_string().into())).await.is_ok()
}

/// Which channel an event belongs to; `None` = connection traffic, handled by the batcher.
fn is_connection_event(e: &Event) -> bool {
    matches!(
        e,
        Event::ConnectionOpened { .. } | Event::ConnectionClosed { .. }
    )
}

fn touches_status(e: &Event) -> bool {
    matches!(
        e,
        Event::ConfigChanged
            | Event::SecurityChanged
            | Event::ProxyStateChanged { .. }
            | Event::NetworkChanged
            | Event::LeakTests
    )
}

async fn run(st: ApiState, mut sock: WebSocket, mut chans: HashSet<String>) {
    let mut rx = st.app.bus.subscribe();
    let mut dns_seq = st.app.resolver.log_since(0).last().map_or(0, |e| e.seq);
    if !send(&mut sock, json!({"type": "hello", "api_version": 1, "channels": CHANNELS, "subscribed": chans, "dns_seq": dns_seq})).await {
        return;
    }
    if chans.contains("status")
        && !send(
            &mut sock,
            json!({"type": "status", "data": crate::routes::status_json(&st)}),
        )
        .await
    {
        return;
    }
    let (mut opened, mut closed, mut other): (Vec<Value>, Vec<Value>, Vec<Value>) =
        (vec![], vec![], vec![]);
    let mut status_dirty = false;
    let mut missed = 0u64;
    let mut tick = tokio::time::interval(BATCH);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                Ok(e) => {
                    if is_connection_event(&e) {
                        if chans.contains("connections") {
                            match e {
                                Event::ConnectionOpened { conn } => { if opened.len() < MAX_ITEMS { opened.push(json!(conn)); } else { missed += 1; } }
                                Event::ConnectionClosed { id, bytes_up, bytes_down } => { if closed.len() < MAX_ITEMS { closed.push(json!({"id": id, "bytes_up": bytes_up, "bytes_down": bytes_down})); } else { missed += 1; } }
                                _ => {}
                            }
                        }
                    } else {
                        if touches_status(&e) && chans.contains("status") { status_dirty = true; }
                        if chans.contains("events") && other.len() < MAX_ITEMS { other.push(json!(e)); }
                    }
                }
                Err(RecvError::Lagged(n)) => missed += n,
                Err(RecvError::Closed) => return,
            },
            _ = tick.tick() => {
                if !opened.is_empty() || !closed.is_empty() {
                    let m = json!({"type": "connections", "opened": std::mem::take(&mut opened), "closed": std::mem::take(&mut closed)});
                    if !send(&mut sock, m).await { return; }
                }
                if !other.is_empty() && !send(&mut sock, json!({"type": "events", "items": std::mem::take(&mut other)})).await { return; }
                if status_dirty {
                    status_dirty = false;
                    if !send(&mut sock, json!({"type": "status", "data": crate::routes::status_json(&st)})).await { return; }
                }
                if chans.contains("dns") {
                    let mut fresh = st.app.resolver.log_since(dns_seq);
                    if !fresh.is_empty() {
                        fresh.truncate(MAX_ITEMS);
                        dns_seq = fresh.last().map_or(dns_seq, |e| e.seq);
                        if !send(&mut sock, json!({"type": "dns", "entries": fresh})).await { return; }
                    }
                }
                if missed > 0 {
                    let n = std::mem::take(&mut missed);
                    if !send(&mut sock, json!({"type": "lagged", "missed": n})).await { return; }
                }
            },
            msg = sock.recv() => match msg {
                Some(Ok(Message::Text(t))) => match serde_json::from_str::<ClientMsg>(&t) {
                    Ok(ClientMsg::Subscribe { channels }) => {
                        chans = parse_channels(channels.into_iter());
                        dns_seq = st.app.resolver.log_since(0).last().map_or(0, |e| e.seq);
                        if !send(&mut sock, json!({"type": "subscribed", "channels": chans})).await { return; }
                        if chans.contains("status") && !send(&mut sock, json!({"type": "status", "data": crate::routes::status_json(&st)})).await { return; }
                    }
                    Ok(ClientMsg::Ping) => { if !send(&mut sock, json!({"type": "pong"})).await { return; } }
                    Err(e) => { if !send(&mut sock, json!({"type": "error", "message": format!("bad message: {e}")})).await { return; } }
                },
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                Some(Ok(_)) => {}
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_channels_are_dropped() {
        let s = parse_channels(["status".to_string(), "bogus".into(), "dns".into()].into_iter());
        assert_eq!(s.len(), 2);
        assert!(s.contains("status") && s.contains("dns"));
    }

    #[test]
    fn client_messages_parse() {
        assert!(matches!(
            serde_json::from_str::<ClientMsg>(r#"{"op":"ping"}"#),
            Ok(ClientMsg::Ping)
        ));
        assert!(matches!(
            serde_json::from_str::<ClientMsg>(r#"{"op":"subscribe","channels":["dns"]}"#),
            Ok(ClientMsg::Subscribe { .. })
        ));
        assert!(serde_json::from_str::<ClientMsg>(r#"{"op":"rm -rf"}"#).is_err());
    }
}
