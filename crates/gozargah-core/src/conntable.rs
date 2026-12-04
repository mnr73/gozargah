//! In-memory ring buffer of recent connections (the data behind the Traffic Monitor and "Why this decision").

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::engine::{Decision, TraceStep};
use crate::model::{Action, Proto};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnRecord {
    pub id: u64,
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub exe: Option<String>,
    pub src: String,
    pub dst_ip: IpAddr,
    pub dst_domain: Option<String>,
    pub dst_port: u16,
    pub proto: Proto,
    pub action: Action,
    pub rule_id: Option<String>,
    pub proxy_id: Option<String>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub started_ms: u64,
    pub ended_ms: Option<u64>,
    pub trace: Vec<TraceStep>,
    /// Set when the connection failed to open (upstream refused, etc.). Never silently retried direct.
    pub error: Option<String>,
}

pub struct NewConn {
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub exe: Option<String>,
    pub src: String,
    pub dst_ip: IpAddr,
    pub dst_domain: Option<String>,
    pub dst_port: u16,
    pub proto: Proto,
    pub decision: Decision,
    pub now_ms: u64,
}

#[derive(Clone)]
pub struct ConnTable {
    inner: Arc<Mutex<Inner>>,
    next_id: Arc<AtomicU64>,
}

struct Inner {
    cap: usize,
    rows: VecDeque<ConnRecord>,
}

impl ConnTable {
    pub fn new(cap: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                cap: cap.max(1),
                rows: VecDeque::new(),
            })),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn open(&self, n: NewConn) -> ConnRecord {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let proxy_id = match &n.decision.action {
            Action::Proxy { proxy_id } => Some(proxy_id.clone()),
            _ => None,
        };
        let rec = ConnRecord {
            id,
            pid: n.pid,
            uid: n.uid,
            exe: n.exe,
            src: n.src,
            dst_ip: n.dst_ip,
            dst_domain: n.dst_domain,
            dst_port: n.dst_port,
            proto: n.proto,
            action: n.decision.action,
            rule_id: n.decision.rule_id,
            proxy_id,
            bytes_up: 0,
            bytes_down: 0,
            started_ms: n.now_ms,
            ended_ms: None,
            trace: n.decision.trace,
            error: None,
        };
        let mut g = self.inner.lock().unwrap();
        if g.rows.len() == g.cap {
            g.rows.pop_front();
        }
        g.rows.push_back(rec.clone());
        rec
    }

    fn with<R>(&self, id: u64, f: impl FnOnce(&mut ConnRecord) -> R) -> Option<R> {
        let mut g = self.inner.lock().unwrap();
        g.rows.iter_mut().rev().find(|r| r.id == id).map(f)
    }

    pub fn add_bytes(&self, id: u64, up: u64, down: u64) {
        self.with(id, |r| {
            r.bytes_up += up;
            r.bytes_down += down;
        });
    }

    pub fn fail(&self, id: u64, err: String, now_ms: u64) {
        self.with(id, |r| {
            r.error = Some(err);
            r.ended_ms = Some(now_ms);
        });
    }

    pub fn close(&self, id: u64, now_ms: u64) -> Option<(u64, u64)> {
        self.with(id, |r| {
            r.ended_ms.get_or_insert(now_ms);
            (r.bytes_up, r.bytes_down)
        })
    }

    pub fn get(&self, id: u64) -> Option<ConnRecord> {
        self.with(id, |r| r.clone())
    }

    /// Newest first.
    pub fn recent(&self, limit: usize) -> Vec<ConnRecord> {
        self.inner
            .lock()
            .unwrap()
            .rows
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    /// Forget finished connections. Open ones stay: they are still real and still counting bytes.
    /// Returns how many rows were removed.
    pub fn clear_closed(&self) -> usize {
        let mut g = self.inner.lock().unwrap();
        let before = g.rows.len();
        g.rows.retain(|r| r.ended_ms.is_none());
        before - g.rows.len()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().rows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn resize(&self, cap: usize) {
        let mut g = self.inner.lock().unwrap();
        g.cap = cap.max(1);
        while g.rows.len() > g.cap {
            g.rows.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nc(port: u16) -> NewConn {
        NewConn {
            pid: Some(1),
            uid: Some(1000),
            exe: Some("/usr/bin/curl".into()),
            src: "10.0.0.1:1".into(),
            dst_ip: "1.1.1.1".parse().unwrap(),
            dst_domain: None,
            dst_port: port,
            proto: Proto::Tcp,
            decision: Decision {
                action: Action::Proxy {
                    proxy_id: "v2".into(),
                },
                rule_id: Some("r".into()),
                trace: vec![],
            },
            now_ms: 10,
        }
    }

    #[test]
    fn clear_forgets_finished_connections_and_keeps_open_ones() {
        let t = ConnTable::new(10);
        let open = t.open(nc(1)).id;
        let done = t.open(nc(2)).id;
        let failed = t.open(nc(3)).id;
        t.close(done, 20);
        t.fail(failed, "proxy down".into(), 21);
        assert_eq!(t.clear_closed(), 2, "the finished one and the failed one");
        assert!(t.get(open).is_some(), "an open connection is still real");
        assert!(t.get(done).is_none() && t.get(failed).is_none());
        // the open one keeps counting and can still be closed afterwards
        t.add_bytes(open, 5, 6);
        assert_eq!(t.close(open, 30), Some((5, 6)));
        assert_eq!(t.clear_closed(), 1);
        assert_eq!(t.clear_closed(), 0, "nothing left to clear");
        assert_eq!(
            t.open(nc(4)).id,
            failed + 1,
            "ids keep increasing: a cleared id is never reused"
        );
    }

    #[test]
    fn ids_increase_and_ring_drops_oldest() {
        let t = ConnTable::new(3);
        let ids: Vec<u64> = (0..5).map(|i| t.open(nc(i)).id).collect();
        assert_eq!(ids, vec![1, 2, 3, 4, 5]);
        assert_eq!(t.len(), 3);
        assert!(t.get(1).is_none() && t.get(2).is_none());
        assert_eq!(
            t.recent(10).iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![5, 4, 3]
        );
    }

    #[test]
    fn bytes_close_and_fail() {
        let t = ConnTable::new(10);
        let id = t.open(nc(80)).id;
        t.add_bytes(id, 10, 5);
        t.add_bytes(id, 1, 1);
        assert_eq!(t.close(id, 99), Some((11, 6)));
        assert_eq!(t.get(id).unwrap().ended_ms, Some(99));
        assert_eq!(t.get(id).unwrap().proxy_id.as_deref(), Some("v2"));
        let id2 = t.open(nc(81)).id;
        t.fail(id2, "refused".into(), 5);
        assert_eq!(t.get(id2).unwrap().error.as_deref(), Some("refused"));
        // closing a record that was already pushed out is not an error
        assert_eq!(t.close(9999, 1), None);
    }

    #[test]
    fn resize_shrinks() {
        let t = ConnTable::new(10);
        for i in 0..6 {
            t.open(nc(i));
        }
        t.resize(2);
        assert_eq!(t.len(), 2);
        assert_eq!(t.recent(5)[0].id, 6);
    }
}
