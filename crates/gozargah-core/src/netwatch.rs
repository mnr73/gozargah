//! Network change detection through rtnetlink multicast (links, IPv4/IPv6 addresses, routes).
//! Bursts of messages (a Wi-Fi reconnect emits dozens) are coalesced: one callback after things were quiet.

use std::io;
use std::time::Duration;

use tokio::io::unix::AsyncFd;

const RTMGRP_LINK: u32 = 1;
const RTMGRP_IPV4_IFADDR: u32 = 0x10;
const RTMGRP_IPV4_ROUTE: u32 = 0x40;
const RTMGRP_IPV6_IFADDR: u32 = 0x100;
const RTMGRP_IPV6_ROUTE: u32 = 0x400;
const QUIET: Duration = Duration::from_millis(1200);

/// Message types we care about (RTM_NEWLINK..RTM_DELROUTE). Our own policy-routing writes (RTM_NEWRULE=32,
/// RTM_DELRULE=33) are NOT in the groups, so re-applying rules cannot trigger itself.
pub fn is_interesting(nlmsg_type: u16) -> bool {
    matches!(nlmsg_type, 16..=19 | 20..=21 | 24..=25)
}

/// Types of all complete netlink messages in a datagram.
pub fn message_types(buf: &[u8]) -> Vec<u16> {
    messages(buf).into_iter().map(|(t, _)| t).collect()
}

/// (type, payload after the 16-byte header) of all complete messages.
pub fn messages(buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut v = Vec::new();
    let mut off = 0;
    while off + 16 <= buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        if len < 16 || off + len > buf.len() {
            break;
        }
        let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        v.push((ty, &buf[off + 16..off + len]));
        off += (len + 3) & !3;
    }
    v
}

const RTA_TABLE: u16 = 15;

/// True for a route message that belongs to OUR policy-routing table. Without this, installing the capture route
/// would look like a network change and trigger a re-apply, a cache flush and a leak-test run after every apply.
pub fn is_own_route(msg_type: u16, payload: &[u8], table: u32) -> bool {
    if !matches!(msg_type, 24 | 25) || payload.len() < 12 {
        return false;
    }
    // struct rtmsg is 12 bytes; attributes follow: len(2) type(2) value, 4-byte aligned
    let mut i = 12;
    while i + 4 <= payload.len() {
        let len = u16::from_ne_bytes([payload[i], payload[i + 1]]) as usize;
        let ty = u16::from_ne_bytes([payload[i + 2], payload[i + 3]]) & 0x3fff;
        if len < 4 || i + len > payload.len() {
            return false;
        }
        if ty == RTA_TABLE && len >= 8 {
            return u32::from_ne_bytes(payload[i + 4..i + 8].try_into().unwrap()) == table;
        }
        i += (len + 3) & !3;
    }
    false
}

/// What a link looked like the last time we saw it. A Wi-Fi driver re-sends `RTM_NEWLINK` every ~13 s with
/// `ifi_change == 0` (only wireless-extension bytes differ); nothing about the network changed, yet re-applying the
/// rules, dropping the DoH connections and forgetting recent DNS failures every 13 s hurts exactly when the network is
/// slow. Only the fields below say anything about connectivity.
#[derive(Default)]
pub struct LinkTable(std::collections::HashMap<u32, LinkSig>);

#[derive(PartialEq, Eq)]
struct LinkSig {
    flags: u32,
    operstate: Option<u8>,
    carrier: Option<u8>,
    mtu: Option<Vec<u8>>,
    address: Option<Vec<u8>>,
    name: Option<Vec<u8>>,
    master: Option<Vec<u8>>,
}

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_MASTER: u16 = 10;
const IFLA_OPERSTATE: u16 = 16;
const IFLA_CARRIER: u16 = 33;

impl LinkTable {
    /// Is this link message a real change? (Records what it saw.) Deleting a link always is.
    fn changed(&mut self, msg_type: u16, payload: &[u8]) -> bool {
        // struct ifinfomsg: family(1) pad(1) type(2) index(4) flags(4) change(4), then attributes
        if payload.len() < 16 {
            return true;
        }
        let index = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
        if msg_type != 16 {
            self.0.remove(&index);
            return true;
        }
        let mut sig = LinkSig {
            flags: u32::from_ne_bytes(payload[8..12].try_into().unwrap()),
            operstate: None,
            carrier: None,
            mtu: None,
            address: None,
            name: None,
            master: None,
        };
        let mut i = 16;
        while i + 4 <= payload.len() {
            let len = u16::from_ne_bytes([payload[i], payload[i + 1]]) as usize;
            let ty = u16::from_ne_bytes([payload[i + 2], payload[i + 3]]) & 0x3fff;
            if len < 4 || i + len > payload.len() {
                return true; // cannot read it: assume the worst
            }
            let v = &payload[i + 4..i + len];
            match ty {
                IFLA_OPERSTATE => sig.operstate = v.first().copied(),
                IFLA_CARRIER => sig.carrier = v.first().copied(),
                IFLA_MTU => sig.mtu = Some(v.to_vec()),
                IFLA_ADDRESS => sig.address = Some(v.to_vec()),
                IFLA_IFNAME => sig.name = Some(v.to_vec()),
                IFLA_MASTER => sig.master = Some(v.to_vec()),
                _ => {}
            }
            i += (len + 3) & !3;
        }
        self.0
            .insert(index, sig)
            .is_none_or(|old| old != self.0[&index])
    }
}

/// Does this datagram contain at least one change worth reacting to?
pub fn relevant(buf: &[u8], own_table: u32, links: &mut LinkTable) -> bool {
    let mut any = false;
    // no short-circuit: every link message must be recorded, or the next one is compared with stale state
    for (t, p) in messages(buf) {
        if !is_interesting(t) {
            continue;
        }
        let real = match t {
            16 | 17 => links.changed(t, p),
            _ => !is_own_route(t, p, own_table),
        };
        any |= real;
    }
    any
}

fn open() -> io::Result<AsyncFd<std::os::fd::OwnedFd>> {
    use std::os::fd::{FromRawFd, OwnedFd};
    // SAFETY: fresh netlink socket, owned by the OwnedFd; sockaddr_nl is plain data.
    unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = OwnedFd::from_raw_fd(fd);
        let mut sa: libc::sockaddr_nl = std::mem::zeroed();
        sa.nl_family = libc::AF_NETLINK as u16;
        sa.nl_groups = RTMGRP_LINK
            | RTMGRP_IPV4_IFADDR
            | RTMGRP_IPV4_ROUTE
            | RTMGRP_IPV6_IFADDR
            | RTMGRP_IPV6_ROUTE;
        if libc::bind(
            fd,
            &sa as *const _ as *const _,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the fd is owned by `owned`, which moves into the AsyncFd and is never closed elsewhere.
        Ok(AsyncFd::register(owned)?)
    }
}

/// Calls `on_change` after each quiet burst of relevant netlink events. Returns only on a socket error.
pub async fn watch<F, Fut>(mut on_change: F) -> io::Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    use std::os::fd::AsRawFd;
    let fd = open()?;
    let mut buf = vec![0u8; 32 * 1024];
    let mut dirty = false;
    let mut links = LinkTable::default();
    loop {
        let wait = if dirty {
            QUIET
        } else {
            Duration::from_secs(3600)
        };
        match tokio::time::timeout(wait, fd.readable()).await {
            Err(_) => {
                if dirty {
                    dirty = false;
                    on_change().await;
                }
            }
            Ok(Err(e)) => return Err(e),
            Ok(Ok(mut g)) => {
                // SAFETY: reading into our own buffer from our own fd.
                let n = unsafe {
                    libc::recv(
                        fd.get_ref().as_raw_fd(),
                        buf.as_mut_ptr() as *mut _,
                        buf.len(),
                        0,
                    )
                };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::WouldBlock {
                        g.clear_ready();
                        continue;
                    }
                    if e.raw_os_error() == Some(libc::ENOBUFS) {
                        dirty = true; // events were lost: assume something changed
                        continue;
                    }
                    return Err(e);
                }
                if relevant(&buf[..n as usize], crate::guard::ROUTE_TABLE, &mut links) {
                    for (t, p) in messages(&buf[..n as usize]) {
                        let table = p.get(4).copied();
                        tracing::debug!(msg_type = t, own = is_own_route(t, p, crate::guard::ROUTE_TABLE), rtm_table_byte = ?table, payload_len = p.len(), "netlink change");
                    }
                    dirty = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(ty: u16, extra: usize) -> Vec<u8> {
        let len = 16 + extra;
        let mut m = Vec::new();
        m.extend_from_slice(&(len as u32).to_ne_bytes());
        m.extend_from_slice(&ty.to_ne_bytes());
        m.extend_from_slice(&[0u8; 10]);
        m.extend_from_slice(&vec![0u8; extra]);
        while m.len() % 4 != 0 {
            m.push(0);
        }
        m
    }

    #[test]
    fn parses_concatenated_messages_and_stops_on_garbage() {
        let mut b = msg(16, 4);
        b.extend(msg(20, 0));
        b.extend(msg(24, 8));
        assert_eq!(message_types(&b), vec![16, 20, 24]);
        b.extend_from_slice(&[0xff; 5]);
        assert_eq!(message_types(&b), vec![16, 20, 24]);
        assert!(message_types(&[1, 2, 3]).is_empty());
        let mut bad = msg(16, 0);
        bad[0..4].copy_from_slice(&1000u32.to_ne_bytes());
        assert!(message_types(&bad).is_empty());
    }

    fn route_msg(ty: u16, table: Option<u32>) -> Vec<u8> {
        let mut payload = vec![2u8, 0, 0, 0, 252, 3, 254, 2, 0, 0, 0, 0]; // rtmsg
        payload.extend_from_slice(&[8, 0, 4, 0, 1, 0, 0, 0]); // RTA_OIF
        if let Some(t) = table {
            payload.extend_from_slice(&[8, 0, 15, 0]);
            payload.extend_from_slice(&t.to_ne_bytes());
        }
        let mut m = Vec::new();
        m.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
        m.extend_from_slice(&ty.to_ne_bytes());
        m.extend_from_slice(&[0u8; 10]);
        m.extend_from_slice(&payload);
        m
    }

    #[test]
    fn our_own_route_table_is_ignored_but_the_main_table_is_not() {
        assert!(
            !relevant(&route_msg(24, Some(2380)), 2380, &mut LinkTable::default()),
            "our table: ignore"
        );
        assert!(!relevant(
            &route_msg(25, Some(2380)),
            2380,
            &mut LinkTable::default()
        ));
        assert!(
            relevant(&route_msg(24, Some(254)), 2380, &mut LinkTable::default()),
            "main table: react"
        );
        assert!(
            relevant(&route_msg(24, None), 2380, &mut LinkTable::default()),
            "no table attribute: react (safe default)"
        );
        let mut both = route_msg(24, Some(2380));
        both.extend(route_msg(24, Some(254)));
        assert!(
            relevant(&both, 2380, &mut LinkTable::default()),
            "one relevant message among ours is enough"
        );
        assert!(
            relevant(&msg(16, 4), 2380, &mut LinkTable::default()),
            "a link change is always relevant"
        );
        assert!(
            !is_own_route(24, &[1, 2, 3], 2380),
            "truncated payload does not panic"
        );
    }

    /// RTM_NEWLINK for `index` with the given flags/operstate and an optional extra wireless attribute.
    fn link_msg(ty: u16, index: u32, flags: u32, operstate: u8, wireless: &[u8]) -> Vec<u8> {
        let mut payload = vec![0u8; 16];
        payload[4..8].copy_from_slice(&index.to_ne_bytes());
        payload[8..12].copy_from_slice(&flags.to_ne_bytes());
        payload.extend_from_slice(&[5, 0, IFLA_OPERSTATE as u8, 0, operstate, 0, 0, 0]);
        payload.extend_from_slice(&[10, 0, IFLA_IFNAME as u8, 0, b'w', b'l', b'0', 0, 0, 0, 0, 0]);
        if !wireless.is_empty() {
            let l = (4 + wireless.len()) as u16;
            payload.extend_from_slice(&l.to_ne_bytes());
            payload.extend_from_slice(&11u16.to_ne_bytes()); // IFLA_WIRELESS
            payload.extend_from_slice(wireless);
            while !payload.len().is_multiple_of(4) {
                payload.push(0);
            }
        }
        let mut m = Vec::new();
        m.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
        m.extend_from_slice(&ty.to_ne_bytes());
        m.extend_from_slice(&[0u8; 10]);
        m.extend_from_slice(&payload);
        m
    }

    #[test]
    fn a_wifi_driver_repeating_the_same_link_state_is_not_a_network_change() {
        let mut links = LinkTable::default();
        let first = link_msg(16, 2, 0x11043, 6, &[1, 2, 3, 4]);
        assert!(
            relevant(&first, 2380, &mut links),
            "the first sight of a link counts"
        );
        // the same link, only the wireless bytes differ, ifi_change == 0: what the driver does every ~13 s
        for w in [[9u8, 9, 9, 9], [7, 7, 7, 7], [1, 2, 3, 4]] {
            let again = link_msg(16, 2, 0x11043, 6, &w);
            assert!(
                !relevant(&again, 2380, &mut links),
                "an identical link state must be ignored"
            );
        }
    }

    #[test]
    fn a_link_that_really_changes_is_still_noticed() {
        let mut links = LinkTable::default();
        assert!(relevant(
            &link_msg(16, 2, 0x11043, 6, &[]),
            2380,
            &mut links
        ));
        assert!(
            relevant(&link_msg(16, 2, 0x1003, 2, &[]), 2380, &mut links),
            "carrier lost: flags and operstate differ"
        );
        assert!(!relevant(
            &link_msg(16, 2, 0x1003, 2, &[1, 1, 1, 1]),
            2380,
            &mut links
        ));
        assert!(
            relevant(&link_msg(16, 2, 0x11043, 6, &[]), 2380, &mut links),
            "carrier is back"
        );
        assert!(
            relevant(&link_msg(17, 2, 0x11043, 6, &[]), 2380, &mut links),
            "a deleted link is always a change"
        );
        assert!(
            relevant(&link_msg(16, 2, 0x11043, 6, &[]), 2380, &mut links),
            "it came back: a new link again"
        );
    }

    #[test]
    fn two_links_are_tracked_apart_and_a_batch_records_all_of_its_messages() {
        let mut links = LinkTable::default();
        let mut batch = link_msg(16, 2, 0x11043, 6, &[]);
        batch.extend(link_msg(16, 3, 0x1043, 6, &[]));
        assert!(relevant(&batch, 2380, &mut links));
        // both are known now: repeating the batch changes nothing, even though only one message could short-circuit
        assert!(
            !relevant(&batch, 2380, &mut links),
            "the second message of a batch must have been recorded too"
        );
        assert!(
            relevant(&link_msg(16, 3, 0x1003, 2, &[]), 2380, &mut links),
            "link 3 changed, link 2 did not"
        );
    }

    #[test]
    fn only_link_addr_route_changes_matter_not_rules_or_neighbours() {
        for t in [16u16, 17, 18, 19, 20, 21, 24, 25] {
            assert!(is_interesting(t), "{t}");
        }
        for t in [32u16, 33, 28, 29, 2, 3] {
            assert!(!is_interesting(t), "{t}");
        }
    }

    /// Real kernel events inside a private namespace: adding an address must trigger exactly one callback.
    #[tokio::test]
    async fn real_address_change_triggers_one_coalesced_callback() {
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n2 = n.clone();
        let h = tokio::spawn(async move {
            let _ = watch(move || {
                let n3 = n2.clone();
                async move {
                    n3.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            })
            .await;
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        for i in 1..=3 {
            let st = std::process::Command::new("ip")
                .args(["addr", "add", &format!("10.77.0.{i}/32"), "dev", "lo"])
                .status();
            if st.map(|s| !s.success()).unwrap_or(true) {
                h.abort();
                eprintln!("skipped: cannot change addresses here (run via scripts/test.sh)");
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(2500)).await;
        h.abort();
        assert_eq!(
            n.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "3 address changes in a burst must give ONE callback"
        );
    }
}
