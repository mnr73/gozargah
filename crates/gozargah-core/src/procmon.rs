//! Process identification: who owns the socket behind a captured connection?
//!   1. netlink `sock_diag` (exact 4-tuple lookup, no /proc/net/* parsing) -> (uid, socket inode)
//!   2. inode -> pid through /proc/<pid>/fd, cached; a miss rescans only processes owned by that uid.
//!   3. pid -> exe / cmdline from /proc.
//!
//! A connection that closes before the lookup cannot be identified: callers get `None` and must treat the
//! process as unknown (phase 0 measured this for sockets closed immediately after sending).

use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::MetadataExt;
use std::sync::Mutex;

use crate::model::Proto;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SockInfo {
    pub uid: u32,
    pub inode: u64,
}

/// The application name given to traffic that comes from a container. Match it with `name=docker-container`.
pub const CONTAINER_APP: &str = "docker-container";

/// True when `ip` is configured on one of this machine's interfaces.
pub fn is_local_addr(ip: std::net::Ipv4Addr) -> bool {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list` with a linked list that freeifaddrs releases; it is only read in between
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return true; // cannot tell: keep the old "unknown" rather than call a host process a container
    }
    let mut found = false;
    let mut cur = list;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list above
        let a = unsafe { &*cur };
        if !a.ifa_addr.is_null() && i32::from(unsafe { (*a.ifa_addr).sa_family }) == libc::AF_INET {
            let sin = a.ifa_addr as *const libc::sockaddr_in;
            let v = Ipv4Addr::from(u32::from_be(unsafe { (*sin).sin_addr.s_addr }));
            if v == ip {
                found = true;
                break;
            }
        }
        cur = a.ifa_next;
    }
    unsafe { libc::freeifaddrs(list) };
    found
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcInfo {
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub exe: Option<String>,
    pub cmdline: Option<String>,
}

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

/// Build one inet_diag_req_v2 netlink message asking for the socket with this exact tuple (IPv4).
pub fn build_diag_request(proto: Proto, src: SocketAddrV4, dst: SocketAddrV4) -> Vec<u8> {
    let mut m = Vec::with_capacity(72);
    m.extend_from_slice(&72u32.to_ne_bytes()); // nlmsg_len
    m.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    m.extend_from_slice(&1u16.to_ne_bytes()); // NLM_F_REQUEST
    m.extend_from_slice(&1u32.to_ne_bytes()); // seq
    m.extend_from_slice(&0u32.to_ne_bytes()); // pid
    m.push(libc::AF_INET as u8);
    m.push(match proto {
        Proto::Tcp => libc::IPPROTO_TCP as u8,
        Proto::Udp => libc::IPPROTO_UDP as u8,
    });
    m.push(0); // ext
    m.push(0); // pad
    m.extend_from_slice(&0xffff_ffffu32.to_ne_bytes()); // all states
    m.extend_from_slice(&src.port().to_be_bytes());
    m.extend_from_slice(&dst.port().to_be_bytes());
    let mut a = [0u8; 16];
    a[..4].copy_from_slice(&src.ip().octets());
    m.extend_from_slice(&a);
    let mut b = [0u8; 16];
    b[..4].copy_from_slice(&dst.ip().octets());
    m.extend_from_slice(&b);
    m.extend_from_slice(&0u32.to_ne_bytes()); // interface
    m.extend_from_slice(&0xffff_ffffu32.to_ne_bytes()); // cookie (wildcard)
    m.extend_from_slice(&0xffff_ffffu32.to_ne_bytes());
    debug_assert_eq!(m.len(), 72);
    m
}

/// Parse a kernel reply buffer. `Ok(None)` = no such socket (ENOENT / empty).
pub fn parse_diag_reply(buf: &[u8]) -> io::Result<Option<SockInfo>> {
    let mut off = 0usize;
    while off + 16 <= buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        if len < 16 || off + len > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink message",
            ));
        }
        let payload = &buf[off + 16..off + len];
        match ty {
            NLMSG_ERROR => {
                let code = i32::from_ne_bytes(payload[..4].try_into().unwrap());
                return if code == 0 || code == -libc::ENOENT {
                    Ok(None)
                } else {
                    Err(io::Error::from_raw_os_error(-code))
                };
            }
            NLMSG_DONE => return Ok(None),
            SOCK_DIAG_BY_FAMILY if payload.len() >= 72 => {
                let uid = u32::from_ne_bytes(payload[64..68].try_into().unwrap());
                let inode = u32::from_ne_bytes(payload[68..72].try_into().unwrap()) as u64;
                return Ok(Some(SockInfo { uid, inode }));
            }
            _ => {}
        }
        off += (len + 3) & !3;
    }
    Ok(None)
}

fn diag_once(proto: Proto, src: SocketAddrV4, dst: SocketAddrV4) -> io::Result<Option<SockInfo>> {
    // SAFETY: plain syscalls on an fd we create and close; buffers are owned Vecs.
    unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 300_000,
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const _,
            std::mem::size_of::<libc::timeval>() as u32,
        );
        let req = build_diag_request(proto, src, dst);
        let r = libc::send(fd, req.as_ptr() as *const _, req.len(), 0);
        if r < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        let mut buf = vec![0u8; 8192];
        let n = libc::recv(fd, buf.as_mut_ptr() as *mut _, buf.len(), 0);
        let err = io::Error::last_os_error();
        libc::close(fd);
        if n < 0 {
            return Err(err);
        }
        parse_diag_reply(&buf[..n as usize])
    }
}

/// Find the socket owned by the CLIENT side of a flow: `src` = the client's local address, `dst` = its peer.
///
/// The kernel treats the two protocols differently (verified against a daemon with a spoofed-source reply
/// socket, where the TCP order returned the wrong, server-side socket for UDP):
///   * TCP looks up the connection from `dst` to `src`, so (src, dst) finds the client socket.
///   * UDP looks up the socket that would RECEIVE a datagram sent from idiag_src to idiag_dst, i.e. the socket
///     whose local address is idiag_dst. To find the client (local = `src`) we must pass (dst, src).
///     That lookup also matches unconnected client sockets (wildcard remote), so no second query is needed.
pub fn sock_diag(
    proto: Proto,
    src: SocketAddrV4,
    dst: SocketAddrV4,
) -> io::Result<Option<SockInfo>> {
    match proto {
        Proto::Tcp => diag_once(proto, src, dst),
        Proto::Udp => diag_once(proto, dst, src),
    }
}

/// Find a UDP socket by its LOCAL address only (wildcard remote). The exact lookup in [`sock_diag`] needs the peer the
/// client really talks to, but after an nft REDIRECT (our DNS listener) the daemon only sees `127.0.0.1:<port>`, while
/// a connected client socket (Go's resolver, for one) is bound to the address it originally dialled. So when the exact
/// lookup finds nothing, list the machine's UDP sockets and pick the one whose local address is `src`.
/// A wildcard socket (`0.0.0.0:port`) matches only when no socket has the exact address; the caller has already made
/// sure `src` is one of this machine's own addresses.
pub fn udp_by_local(src: SocketAddrV4) -> io::Result<Option<SockInfo>> {
    // SAFETY: plain syscalls on an fd we create and close; buffers are owned Vecs.
    unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 300_000,
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const _,
            std::mem::size_of::<libc::timeval>() as u32,
        );
        let mut req = build_diag_request(
            Proto::Udp,
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        );
        // NLM_F_REQUEST | NLM_F_DUMP (ROOT | MATCH): every UDP socket, not one tuple
        req[6..8].copy_from_slice(&0x301u16.to_ne_bytes());
        if libc::send(fd, req.as_ptr() as *const _, req.len(), 0) < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        let mut best: Option<(bool, SockInfo)> = None; // (exact address, info)
        let mut buf = vec![0u8; 65536];
        'recv: loop {
            let n = libc::recv(fd, buf.as_mut_ptr() as *mut _, buf.len(), 0);
            if n <= 0 {
                break;
            }
            let b = &buf[..n as usize];
            let mut off = 0usize;
            while off + 16 <= b.len() {
                let len = u32::from_ne_bytes(b[off..off + 4].try_into().unwrap()) as usize;
                let ty = u16::from_ne_bytes(b[off + 4..off + 6].try_into().unwrap());
                if len < 16 || off + len > b.len() {
                    break 'recv;
                }
                match ty {
                    NLMSG_DONE | NLMSG_ERROR => break 'recv,
                    SOCK_DIAG_BY_FAMILY if len - 16 >= 72 => {
                        let m = &b[off + 16..off + len];
                        let port = u16::from_be_bytes([m[4], m[5]]);
                        let ip = Ipv4Addr::new(m[8], m[9], m[10], m[11]);
                        if port == src.port() && (ip == *src.ip() || ip.is_unspecified()) {
                            let info = SockInfo {
                                uid: u32::from_ne_bytes(m[64..68].try_into().unwrap()),
                                inode: u64::from(u32::from_ne_bytes(m[68..72].try_into().unwrap())),
                            };
                            let exact = ip == *src.ip();
                            if best.as_ref().is_none_or(|(e, _)| exact && !e) {
                                best = Some((exact, info));
                            }
                        }
                    }
                    _ => {}
                }
                off += (len + 3) & !3;
            }
        }
        libc::close(fd);
        Ok(best.map(|(_, i)| i))
    }
}

#[derive(Default)]
struct PidCache {
    map: HashMap<u64, u32>,
}

#[derive(Default)]
pub struct ProcMon {
    cache: Mutex<PidCache>,
    scan: Mutex<()>, // single-flight: a burst of misses triggers one scan at a time
}

impl ProcMon {
    pub fn new() -> Self {
        Self::default()
    }

    /// Blocking. Call from `spawn_blocking`.
    pub fn identify(&self, proto: Proto, src: SocketAddrV4, dst: SocketAddrV4) -> ProcInfo {
        let local = is_local_addr(*src.ip());
        // a UDP lookup matches by port alone when a socket is bound to 0.0.0.0, so a container's 172.17.0.5:<p> could be
        // taken for a host socket that happens to use port <p>: a source that is not ours is never looked up
        let found = if proto == Proto::Udp && !local {
            None
        } else {
            match sock_diag(proto, src, dst) {
                Ok(Some(i)) => Some(i),
                // a connected UDP client (Go resolvers) does not match the redirected destination: find it by where
                // it listens instead
                Ok(None) if proto == Proto::Udp => udp_by_local(src).ok().flatten(),
                Ok(None) | Err(_) => None,
            }
        };
        let Some(info) = found else {
            // no socket on this machine owns the connection. When its source address is not ours either, it did not
            // start here: it is a container (or another machine behind a bridge) and gets a name of its own, so rules
            // can tell it from a host process that just could not be identified
            if !local {
                return ProcInfo {
                    exe: Some(CONTAINER_APP.into()),
                    ..Default::default()
                };
            }
            return ProcInfo::default();
        };
        let mut p = ProcInfo {
            uid: Some(info.uid),
            ..Default::default()
        };
        if let Some(pid) = self.pid_for_inode(info.inode, info.uid) {
            p.pid = Some(pid);
            p.exe = read_exe(pid);
            p.cmdline = read_cmdline(pid);
            if p.exe.is_none() {
                // process exited between lookup and readlink: unknown, not a wrong guess
                p.pid = None;
            }
        }
        p
    }

    fn pid_for_inode(&self, inode: u64, uid: u32) -> Option<u32> {
        // the guard must be gone before the body runs: in `if let Some(x) = lock().get()` it lives to the end of the
        // `if`, and locking again inside waited for itself for ever
        let cached = self.cache.lock().unwrap().map.get(&inode).copied();
        if let Some(pid) = cached {
            if fd_has_inode(pid, inode) {
                return Some(pid);
            }
            self.cache.lock().unwrap().map.remove(&inode);
        }
        let _g = self.scan.lock().unwrap();
        let again = self.cache.lock().unwrap().map.get(&inode).copied();
        if let Some(pid) = again {
            return Some(pid); // another thread's scan found it while we waited
        }
        scan_uid(uid, &mut self.cache.lock().unwrap().map);
        let mut c = self.cache.lock().unwrap();
        if c.map.len() > 100_000 {
            c.map.clear();
            return None;
        }
        c.map.get(&inode).copied()
    }
}

fn fd_has_inode(pid: u32, inode: u64) -> bool {
    let needle = format!("socket:[{inode}]");
    fs::read_dir(format!("/proc/{pid}/fd"))
        .map(|d| {
            d.flatten().any(|e| {
                fs::read_link(e.path())
                    .map(|t| t.to_string_lossy() == needle)
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

/// Scan processes owned by `uid` and remember every socket inode we see (fills the cache for neighbours too).
fn scan_uid(uid: u32, map: &mut HashMap<u64, u32>) -> usize {
    let mut n = 0;
    let Ok(rd) = fs::read_dir("/proc") else {
        return 0;
    };
    for e in rd.flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if e.metadata().map(|m| m.uid() != uid).unwrap_or(true) {
            continue;
        }
        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(t) = fs::read_link(fd.path()) {
                let t = t.to_string_lossy();
                if let Some(rest) = t.strip_prefix("socket:[") {
                    if let Ok(ino) = rest.trim_end_matches(']').parse::<u64>() {
                        map.insert(ino, pid);
                        n += 1;
                    }
                }
            }
        }
    }
    n
}

pub fn read_exe(pid: u32) -> Option<String> {
    let p = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let s = p.to_string_lossy().to_string();
    Some(
        s.strip_suffix(" (deleted)")
            .map(str::to_string)
            .unwrap_or(s),
    )
}

pub fn read_cmdline(pid: u32) -> Option<String> {
    let b = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let s = String::from_utf8_lossy(&b).replace('\0', " ");
    let s = s.trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_addresses_of_this_machine_are_local() {
        assert!(is_local_addr(Ipv4Addr::LOCALHOST));
        // a documentation address (RFC 5737) is never configured on a host
        assert!(!is_local_addr(Ipv4Addr::new(192, 0, 2, 77)));
    }

    #[test]
    fn a_connection_from_a_foreign_source_with_no_socket_is_a_container() {
        let pm = ProcMon::default();
        let p = pm.identify(
            Proto::Tcp,
            "192.0.2.77:40000".parse().unwrap(),
            "192.0.2.9:443".parse().unwrap(),
        );
        assert_eq!(p.exe.as_deref(), Some(CONTAINER_APP));
        assert_eq!(p.pid, None);
    }

    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn request_layout_is_72_bytes_with_big_endian_ports() {
        let r = build_diag_request(
            Proto::Tcp,
            "10.0.0.1:1234".parse().unwrap(),
            "1.2.3.4:80".parse().unwrap(),
        );
        assert_eq!(r.len(), 72);
        assert_eq!(u16::from_ne_bytes([r[4], r[5]]), SOCK_DIAG_BY_FAMILY);
        assert_eq!(r[16], libc::AF_INET as u8);
        assert_eq!(r[17], libc::IPPROTO_TCP as u8);
        assert_eq!(&r[24..26], &1234u16.to_be_bytes());
        assert_eq!(&r[26..28], &80u16.to_be_bytes());
        assert_eq!(&r[28..32], &[10, 0, 0, 1]);
    }

    #[test]
    fn parses_reply_error_and_data() {
        // NLMSG_ERROR with ENOENT
        let mut e = Vec::new();
        e.extend_from_slice(&36u32.to_ne_bytes());
        e.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        e.extend_from_slice(&[0u8; 10]);
        e.extend_from_slice(&(-libc::ENOENT).to_ne_bytes());
        e.extend_from_slice(&[0u8; 16]);
        assert_eq!(parse_diag_reply(&e).unwrap(), None);
        // data
        let mut d = Vec::new();
        d.extend_from_slice(&(16u32 + 72).to_ne_bytes());
        d.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        d.extend_from_slice(&[0u8; 10]);
        let mut p = vec![0u8; 72];
        p[64..68].copy_from_slice(&1000u32.to_ne_bytes());
        p[68..72].copy_from_slice(&424242u32.to_ne_bytes());
        d.extend_from_slice(&p);
        assert_eq!(
            parse_diag_reply(&d).unwrap(),
            Some(SockInfo {
                uid: 1000,
                inode: 424242
            })
        );
        assert!(parse_diag_reply(&d[..20]).is_err());
    }

    #[test]
    fn identifies_own_tcp_connection() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (SocketAddrV4Wrap(src), SocketAddrV4Wrap(dst)) =
            (v4(c.local_addr().unwrap()), v4(c.peer_addr().unwrap()));
        let pm = ProcMon::new();
        let p = pm.identify(Proto::Tcp, src, dst);
        {
            use std::os::fd::AsRawFd;
            let info = sock_diag(Proto::Tcp, src, dst).unwrap().unwrap();
            assert_eq!(
                info.inode,
                inode_of(c.as_raw_fd()),
                "TCP lookup must return the client socket"
            );
        }
        assert_eq!(p.pid, Some(std::process::id()));
        assert!(p.exe.is_some());
        assert_eq!(p.uid, Some(unsafe { libc::getuid() }));
        drop(c);
    }

    fn inode_of(fd: i32) -> u64 {
        let l = fs::read_link(format!("/proc/self/fd/{fd}"))
            .unwrap()
            .to_string_lossy()
            .to_string();
        l.trim_start_matches("socket:[")
            .trim_end_matches(']')
            .parse()
            .unwrap()
    }

    /// Both sockets belong to this process, so pid alone cannot tell them apart: compare the INODE.
    /// (The first version of this test passed while the lookup returned the server socket.)
    #[test]
    fn udp_lookup_returns_the_client_socket_not_the_server_socket() {
        use std::os::fd::AsRawFd;
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let cli = UdpSocket::bind("127.0.0.1:0").unwrap();
        cli.connect(srv.local_addr().unwrap()).unwrap();
        let (SocketAddrV4Wrap(src), SocketAddrV4Wrap(dst)) =
            (v4(cli.local_addr().unwrap()), v4(srv.local_addr().unwrap()));
        let info = sock_diag(Proto::Udp, src, dst).unwrap().unwrap();
        assert_eq!(
            info.inode,
            inode_of(cli.as_raw_fd()),
            "found the wrong socket"
        );
        assert_ne!(info.inode, inode_of(srv.as_raw_fd()));
        // an UNCONNECTED client socket (sendto-style) is found as well
        let loose = UdpSocket::bind("127.0.0.1:0").unwrap();
        let SocketAddrV4Wrap(lsrc) = v4(loose.local_addr().unwrap());
        let info = sock_diag(Proto::Udp, lsrc, dst).unwrap().unwrap();
        assert_eq!(info.inode, inode_of(loose.as_raw_fd()));
    }

    #[test]
    fn identifies_own_connected_udp_socket_and_unknown_tuple_is_none() {
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let cli = UdpSocket::bind("127.0.0.1:0").unwrap();
        cli.connect(srv.local_addr().unwrap()).unwrap();
        let (SocketAddrV4Wrap(src), SocketAddrV4Wrap(dst)) =
            (v4(cli.local_addr().unwrap()), v4(srv.local_addr().unwrap()));
        let p = ProcMon::new().identify(Proto::Udp, src, dst);
        assert_eq!(p.pid, Some(std::process::id()));
        let nobody = ProcMon::new().identify(
            Proto::Tcp,
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
        );
        assert_eq!(nobody, ProcInfo::default());
    }

    #[test]
    fn a_connected_udp_client_is_found_even_when_the_asked_peer_is_not_its_peer() {
        // after nft REDIRECTs a DNS query the client's socket still says "connected to 9.9.9.9:53", but the daemon
        // only knows the query came to 127.0.0.1:<dns port>; an exact lookup on that pair finds nothing
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let cli = UdpSocket::bind("127.0.0.1:0").unwrap();
        cli.connect(peer.local_addr().unwrap()).unwrap();
        let SocketAddrV4Wrap(src) = v4(cli.local_addr().unwrap());
        let redirected: SocketAddrV4 = "127.0.0.1:7891".parse().unwrap();
        let p = ProcMon::new().identify(Proto::Udp, src, redirected);
        assert_eq!(
            p.pid,
            Some(std::process::id()),
            "the client must be recognised"
        );
    }

    #[test]
    fn a_foreign_source_port_never_matches_a_host_socket_by_port_alone() {
        // a container's 172.17.0.5:<p> must not be taken for a host socket that happens to use port <p> on 0.0.0.0
        let host = UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = host.local_addr().unwrap().port();
        let foreign = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 77), port);
        let p = ProcMon::new().identify(Proto::Udp, foreign, "127.0.0.1:7891".parse().unwrap());
        assert_ne!(p.pid, Some(std::process::id()));
    }

    struct SocketAddrV4Wrap(SocketAddrV4);
    fn v4(a: std::net::SocketAddr) -> SocketAddrV4Wrap {
        match a {
            std::net::SocketAddr::V4(v) => SocketAddrV4Wrap(v),
            _ => panic!("v4 only"),
        }
    }

    /// A cache entry whose process no longer holds the socket (it closed it, or the number was reused) is the
    /// everyday case on a long-running daemon. Looking it up used to take the cache lock twice in one statement and
    /// wait for itself for ever, which froze every later lookup and, with them, every captured connection.
    #[test]
    fn a_stale_cache_entry_does_not_freeze_the_lookup() {
        let pm = std::sync::Arc::new(ProcMon::new());
        // a pid that certainly does not hold this inode
        pm.cache
            .lock()
            .unwrap()
            .map
            .insert(4_000_000_001, std::process::id());
        let (tx, rx) = std::sync::mpsc::channel();
        let p2 = pm.clone();
        std::thread::spawn(move || {
            let r = p2.pid_for_inode(4_000_000_001, 0);
            let _ = tx.send(r);
        });
        let r = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("pid_for_inode never returned: it is waiting for its own lock");
        assert_eq!(
            r, None,
            "the stale entry is dropped and the inode is simply unknown"
        );
        // and the lock is free for the next caller
        assert!(pm.cache.try_lock().is_ok());
        assert!(!pm.cache.lock().unwrap().map.contains_key(&4_000_000_001));
    }
}
