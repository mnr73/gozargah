//! Failed-login throttling: per client address, exponential back-off after 5 failures, plus a global cap so a
//! botnet rotating addresses still cannot brute-force the password at line speed.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const FREE_TRIES: u32 = 5;
const MAX_LOCK: Duration = Duration::from_secs(15 * 60);
const GLOBAL_WINDOW: Duration = Duration::from_secs(60);
const GLOBAL_MAX_FAILS: usize = 60;

#[derive(Default)]
struct Entry {
    fails: u32,
    locked_until: Option<Instant>,
}

#[derive(Default)]
pub struct Limiter {
    per_ip: Mutex<HashMap<IpAddr, Entry>>,
    recent: Mutex<Vec<Instant>>,
}

impl Limiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// `Err(seconds)` when this address (or everybody) must wait.
    pub fn check(&self, ip: IpAddr, now: Instant) -> Result<(), u64> {
        {
            let mut r = self.recent.lock().unwrap();
            r.retain(|t| now.duration_since(*t) < GLOBAL_WINDOW);
            if r.len() >= GLOBAL_MAX_FAILS {
                return Err(GLOBAL_WINDOW.as_secs());
            }
        }
        let m = self.per_ip.lock().unwrap();
        if let Some(until) = m.get(&ip).and_then(|e| e.locked_until) {
            if until > now {
                return Err((until - now).as_secs().max(1));
            }
        }
        Ok(())
    }

    pub fn failure(&self, ip: IpAddr, now: Instant) {
        self.recent.lock().unwrap().push(now);
        let mut m = self.per_ip.lock().unwrap();
        if m.len() > 4096 {
            m.retain(|_, e| e.locked_until.is_some_and(|u| u > now));
        }
        let e = m.entry(ip).or_default();
        e.fails += 1;
        if e.fails >= FREE_TRIES {
            let secs = 2u64.saturating_pow(e.fails - FREE_TRIES + 1);
            e.locked_until = Some(now + Duration::from_secs(secs).min(MAX_LOCK));
        }
    }

    pub fn success(&self, ip: IpAddr) {
        self.per_ip.lock().unwrap().remove(&ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    #[test]
    fn five_free_tries_then_growing_lockout_per_address() {
        let l = Limiter::new();
        let t = Instant::now();
        for _ in 0..4 {
            l.failure(ip(1), t);
            assert!(l.check(ip(1), t).is_ok());
        }
        l.failure(ip(1), t); // 5th
        let first = l.check(ip(1), t).unwrap_err();
        assert!((1..=2).contains(&first));
        l.failure(ip(1), t); // 6th
        assert!(l.check(ip(1), t).unwrap_err() >= 3);
        assert!(l.check(ip(2), t).is_ok(), "another address is unaffected");
        assert!(
            l.check(ip(1), t + Duration::from_secs(120)).is_ok(),
            "the lock expires"
        );
        l.success(ip(1));
        l.failure(ip(1), t);
        assert!(l.check(ip(1), t).is_ok(), "success resets the counter");
    }

    #[test]
    fn global_cap_stops_address_rotation() {
        let l = Limiter::new();
        let t = Instant::now();
        for i in 0..GLOBAL_MAX_FAILS {
            l.failure(IpAddr::from([172, 16, (i / 250) as u8, (i % 250) as u8]), t);
        }
        assert!(l.check(ip(200), t).is_err());
        assert!(l.check(ip(200), t + Duration::from_secs(61)).is_ok());
    }
}
