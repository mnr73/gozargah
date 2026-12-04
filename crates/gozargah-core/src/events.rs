//! Internal event bus (tokio broadcast). Slow subscribers lose old events instead of blocking the relay.

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::conntable::ConnRecord;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    ConnectionOpened {
        conn: Box<ConnRecord>,
    },
    ConnectionClosed {
        id: u64,
        bytes_up: u64,
        bytes_down: u64,
    },
    /// Emitted whenever a connection was blocked only because its proxy is down.
    ProxyDown {
        proxy_id: String,
        conn_id: u64,
    },
    ProxyStateChanged {
        proxy_id: String,
        state: ProxyState,
    },
    ConfigChanged,
    /// The Traffic Monitor was cleared: finished rows are gone, open connections stay.
    ConnectionsCleared,
    /// The verified security state or feature set changed.
    SecurityChanged,
    LeakTests,
    NetworkChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyState {
    Unknown,
    Up,
    Degraded,
    Down,
}

#[derive(Clone)]
pub struct Bus(broadcast::Sender<Event>);

impl Bus {
    pub fn new() -> Self {
        Self(broadcast::channel(1024).0)
    }
    pub fn emit(&self, e: Event) {
        let _ = self.0.send(e); // no subscribers is fine
    }
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.0.subscribe()
    }
}

impl Default for Bus {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn subscribers_get_events_and_no_subscriber_is_ok() {
        let bus = Bus::new();
        bus.emit(Event::ConfigChanged); // nobody listening
        let mut rx = bus.subscribe();
        bus.emit(Event::NetworkChanged);
        assert!(matches!(rx.recv().await.unwrap(), Event::NetworkChanged));
    }
}
