//! Gozargah phase-0 spike (throwaway). TCP only: TPROXY listener -> rules -> direct / SOCKS5 / block.
//! usage: gzg-spike <listen_port> <upstream_ip:port> <rules_file>
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd};
use std::thread;
use std::time::{Duration, Instant};

const BYPASS_MARK: u32 = 0x475a;

#[derive(Clone, Debug, PartialEq)]
enum Action { Proxy, Direct, Block }

struct Rule { kind: String, pat: String, action: Action }

fn parse_rules(path: &str) -> Vec<Rule> {
    let mut v = vec![];
    for l in fs::read_to_string(path).expect("rules").lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') { continue; }
        let (m, a) = l.rsplit_once(' ').expect("bad rule");
        let (k, p) = m.split_once('=').unwrap_or(("default", ""));
        let action = match a { "proxy" => Action::Proxy, "direct" => Action::Direct, _ => Action::Block };
        v.push(Rule { kind: k.to_string(), pat: p.trim().to_string(), action });
    }
    v
}

fn glob(p: &str, s: &str) -> bool {
    let parts: Vec<&str> = p.split('*').collect();
    if parts.len() == 1 { return p == s; }
    let mut pos = 0usize;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() { continue; }
        match s[pos..].find(part) {
            Some(idx) => { if i == 0 && idx != 0 { return false; } pos += idx + part.len(); }
            None => return false,
        }
    }
    parts.last().map_or(true, |l| l.is_empty() || s.ends_with(l))
}

fn cidr_match(c: &str, ip: Ipv4Addr) -> bool {
    let (net, bits) = c.split_once('/').unwrap_or((c, "32"));
    let net: Ipv4Addr = net.parse().unwrap();
    let bits: u32 = bits.parse().unwrap();
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    (u32::from(net) & mask) == (u32::from(ip) & mask)
}

fn decide(rules: &[Rule], exe: &str, dst: SocketAddrV4) -> (Action, String) {
    let dom = domains().lock().unwrap().get(dst.ip()).cloned().unwrap_or_default();
    for (i, r) in rules.iter().enumerate() {
        let hit = match r.kind.as_str() {
            "exe" => glob(&r.pat, exe),
            "domain" => !dom.is_empty() && glob(&r.pat, &dom),
            "cidr" => cidr_match(&r.pat, *dst.ip()),
            "port" => r.pat.parse::<u16>().ok() == Some(dst.port()),
            _ => true,
        };
        if hit { return (r.action.clone(), format!("rule#{} {}={}", i + 1, r.kind, r.pat)); }
    }
    (Action::Block, "no-rule".into())
}

fn hexaddr(a: SocketAddrV4) -> String { format!("{:08X}:{:04X}", u32::from_ne_bytes(a.ip().octets()), a.port()) }

/// (uid, inode) of the client socket src->dst, from /proc/net/tcp (spike; real impl uses netlink sock_diag).
fn find_socket(src: SocketAddrV4, dst: SocketAddrV4) -> Option<(u32, u64)> {
    let (l, r) = (hexaddr(src), hexaddr(dst));
    for line in fs::read_to_string("/proc/net/tcp").ok()?.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() > 9 && f[1] == l && f[2] == r { return Some((f[7].parse().ok()?, f[9].parse().ok()?)); }
    }
    None
}

fn inode_to_pid(inode: u64) -> Option<u32> {
    let needle = format!("socket:[{}]", inode);
    for e in fs::read_dir("/proc").ok()?.flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else { continue };
        let Ok(fds) = fs::read_dir(format!("/proc/{}/fd", pid)) else { continue };
        for fd in fds.flatten() {
            if let Ok(t) = fs::read_link(fd.path()) { if t.to_string_lossy() == needle { return Some(pid); } }
        }
    }
    None
}

fn tproxy_listener(port: u16) -> TcpListener {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        let one: libc::c_int = 1;
        let sz = std::mem::size_of::<libc::c_int>() as u32;
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one as *const _ as *const _, sz);
        if libc::setsockopt(fd, libc::SOL_IP, libc::IP_TRANSPARENT, &one as *const _ as *const _, sz) != 0 {
            panic!("IP_TRANSPARENT: {}", std::io::Error::last_os_error());
        }
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as u16; sa.sin_port = port.to_be(); sa.sin_addr.s_addr = 0;
        if libc::bind(fd, &sa as *const _ as *const _, std::mem::size_of::<libc::sockaddr_in>() as u32) != 0 { panic!("bind: {}", std::io::Error::last_os_error()); }
        libc::listen(fd, 256);
        TcpListener::from_raw_fd(fd)
    }
}

/// Outbound connect carrying SO_MARK so our own sockets bypass capture (no loop).
fn marked_connect(to: SocketAddrV4, timeout: Duration) -> std::io::Result<TcpStream> {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        let m = BYPASS_MARK;
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_MARK, &m as *const _ as *const _, 4);
        let tv = libc::timeval { tv_sec: timeout.as_secs() as _, tv_usec: 0 };
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDTIMEO, &tv as *const _ as *const _, std::mem::size_of::<libc::timeval>() as u32);
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as u16; sa.sin_port = to.port().to_be(); sa.sin_addr.s_addr = u32::from_ne_bytes(to.ip().octets());
        if libc::connect(fd, &sa as *const _ as *const _, std::mem::size_of::<libc::sockaddr_in>() as u32) != 0 {
            let e = std::io::Error::last_os_error(); libc::close(fd); return Err(e);
        }
        Ok(TcpStream::from_raw_fd(fd))
    }
}

fn socks5_connect(up: SocketAddrV4, dst: SocketAddrV4) -> std::io::Result<TcpStream> {
    // use the learned domain (from our own DNS) when we have one: remote resolve, no DNS leak
    let t = match domains().lock().unwrap().get(dst.ip()) { Some(d) => Target::Domain(d.clone(), dst.port()), None => Target::Ip(dst) };
    socks5_connect_to(up, t)
}

fn socks5_connect_to(up: SocketAddrV4, dst: Target) -> std::io::Result<TcpStream> {
    let mut s = marked_connect(up, Duration::from_secs(5))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(&[5, 1, 0])?;
    let mut r = [0u8; 2]; s.read_exact(&mut r)?;
    if r != [5, 0] { return Err(std::io::Error::other("socks auth")); }
    let mut req = vec![5, 1, 0];
    match dst {
        Target::Ip(a) => { req.push(1); req.extend_from_slice(&a.ip().octets()); req.extend_from_slice(&a.port().to_be_bytes()); }
        Target::Domain(d, p) => { req.push(3); req.push(d.len() as u8); req.extend_from_slice(d.as_bytes()); req.extend_from_slice(&p.to_be_bytes()); }
    }
    s.write_all(&req)?;
    let mut h = [0u8; 10]; s.read_exact(&mut h)?;
    if h[1] != 0 { return Err(std::io::Error::other(format!("socks reply {}", h[1]))); }
    s.set_read_timeout(None)?;
    Ok(s)
}

fn relay(a: TcpStream, b: TcpStream) {
    let (mut a2, mut b2) = (a.try_clone().unwrap(), b.try_clone().unwrap());
    let t = thread::spawn(move || { let _ = std::io::copy(&mut a2, &mut b2); let _ = b2.shutdown(std::net::Shutdown::Write); });
    let (mut a3, mut b3) = (a, b);
    let _ = std::io::copy(&mut b3, &mut a3); let _ = a3.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

fn handle(c: TcpStream, up: SocketAddrV4, rules: &[Rule]) {
    let t0 = Instant::now();
    let (SocketAddr::V4(src), SocketAddr::V4(dst)) = (c.peer_addr().unwrap(), c.local_addr().unwrap()) else { return };
    let (mut exe, mut pid, mut uid) = ("<unknown>".to_string(), 0u32, 0u32);
    if let Some((u, ino)) = find_socket(src, dst) {
        uid = u;
        if let Some(p) = inode_to_pid(ino) { pid = p; if let Ok(e) = fs::read_link(format!("/proc/{}/exe", p)) { exe = e.to_string_lossy().into(); } }
    }
    let lookup_us = t0.elapsed().as_micros();
    let (action, why) = decide(rules, &exe, dst);
    let (res, how): (std::io::Result<TcpStream>, &str) = match action {
        Action::Block => { eprintln!("GZG pid={pid} uid={uid} exe={exe} {src} -> {dst} => BLOCK ({why}) lookup={lookup_us}us"); return; }
        Action::Direct => (marked_connect(dst, Duration::from_secs(5)), "DIRECT"),
        Action::Proxy => (socks5_connect(up, dst), "PROXY"),
    };
    match res {
        Ok(o) => { eprintln!("GZG pid={pid} uid={uid} exe={exe} {src} -> {dst} => {how} ({why}) lookup={lookup_us}us"); relay(c, o); }
        // fail-closed: never fall back to direct
        Err(e) => eprintln!("GZG pid={pid} uid={uid} exe={exe} {src} -> {dst} => {how} FAILED-CLOSED: {e} ({why})"),
    }
}



// ---------------------------------------------------------------- DNS (resolver + IP->domain map)
static DOMAINS: std::sync::OnceLock<Mutex<HashMap<Ipv4Addr, String>>> = std::sync::OnceLock::new();
fn domains() -> &'static Mutex<HashMap<Ipv4Addr, String>> { DOMAINS.get_or_init(|| Mutex::new(HashMap::new())) }
static DNS_COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn skip_name(m: &[u8], mut i: usize) -> usize {
    loop { let l = m[i] as usize; if l == 0 { return i + 1; } if l & 0xC0 == 0xC0 { return i + 2; } i += l + 1; }
}
fn read_qname(m: &[u8]) -> String {
    let (mut i, mut v) = (12usize, vec![]);
    while m[i] != 0 { let l = m[i] as usize; v.push(String::from_utf8_lossy(&m[i + 1..i + 1 + l]).to_string()); i += l + 1; }
    v.join(".")
}
fn learn(resp: &[u8], qname: &str) {
    if resp.len() < 12 { return; }
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut i = skip_name(resp, 12) + 4;
    for _ in 0..an {
        if i + 10 > resp.len() { return; }
        i = skip_name(resp, i);
        let t = u16::from_be_bytes([resp[i], resp[i + 1]]); let rl = u16::from_be_bytes([resp[i + 8], resp[i + 9]]) as usize; i += 10;
        if t == 1 && rl == 4 && i + 4 <= resp.len() { domains().lock().unwrap().insert(Ipv4Addr::new(resp[i], resp[i + 1], resp[i + 2], resp[i + 3]), qname.to_string()); }
        i += rl;
    }
}

/// Resolve one wire-format query over "DoH" (HTTP POST, via the SOCKS upstream with the DOMAIN, fail-closed).
fn doh_query(q: &[u8], up: SocketAddrV4, doh: &str) -> std::io::Result<Vec<u8>> {
    let (host, port) = doh.rsplit_once(':').unwrap();
    let mut s = socks5_connect_to(up, Target::Domain(host.to_string(), port.parse().unwrap()))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(s, "POST /dns-query HTTP/1.0\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\n\r\n", q.len())?;
    s.write_all(q)?;
    let mut r = vec![]; s.read_to_end(&mut r)?;
    let p = r.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| std::io::Error::other("bad doh response"))?;
    Ok(r[p + 4..].to_vec())
}

fn servfail(q: &[u8]) -> Vec<u8> { let mut r = q.to_vec(); if r.len() > 3 { r[2] = 0x81; r[3] = 0x82; } r }

fn resolve(q: &[u8], up: SocketAddrV4, doh: &str, proto: &str) -> Vec<u8> {
    DNS_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = read_qname(q);
    match doh_query(q, up, doh) {
        Ok(r) => { learn(&r, &name); eprintln!("GZG-DNS {proto} {name} => answered via DoH"); r }
        // fail-closed: NO fallback to plain DNS
        Err(e) => { eprintln!("GZG-DNS {proto} {name} => SERVFAIL (DoH failed: {e}; no fallback)"); servfail(q) }
    }
}

fn dns_loop(port: u16, up: SocketAddrV4, doh: &'static str) {
    let u = UdpSocket::bind(("127.0.0.1", port)).expect("dns udp");
    thread::spawn(move || {
        let t = TcpListener::bind(("127.0.0.1", port)).expect("dns tcp");
        for c in t.incoming().flatten() { thread::spawn(move || {
            let mut c = c; let mut l = [0u8; 2];
            while c.read_exact(&mut l).is_ok() {
                let mut q = vec![0u8; u16::from_be_bytes(l) as usize]; if c.read_exact(&mut q).is_err() { break; }
                let r = resolve(&q, up, doh, "tcp"); let _ = c.write_all(&(r.len() as u16).to_be_bytes()); let _ = c.write_all(&r);
            } }); }
    });
    let mut buf = vec![0u8; 4096];
    loop {
        let Ok((n, a)) = u.recv_from(&mut buf) else { continue };
        let q = buf[..n].to_vec(); let u2 = u.try_clone().unwrap();
        thread::spawn(move || { let r = resolve(&q, up, doh, "udp"); let _ = u2.send_to(&r, a); });
    }
}

enum Target { Ip(SocketAddrV4), Domain(String, u16) }

// ---------------------------------------------------------------- UDP
use std::collections::HashMap;
use std::net::UdpSocket;
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};

fn sockaddr(a: SocketAddrV4) -> libc::sockaddr_in {
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as u16; sa.sin_port = a.port().to_be(); sa.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
    sa
}
fn setopt(fd: i32, lvl: i32, name: i32, v: i32) { unsafe { libc::setsockopt(fd, lvl, name, &v as *const _ as *const _, 4); } }

fn udp_socket(transparent: bool, bind: Option<SocketAddrV4>) -> UdpSocket {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        setopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
        setopt(fd, libc::SOL_SOCKET, libc::SO_MARK, BYPASS_MARK as i32); // never captured again
        if transparent { setopt(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1); }
        if let Some(b) = bind {
            let sa = sockaddr(b);
            if libc::bind(fd, &sa as *const _ as *const _, std::mem::size_of::<libc::sockaddr_in>() as u32) != 0 { panic!("udp bind {b}: {}", std::io::Error::last_os_error()); }
        }
        UdpSocket::from_raw_fd(fd)
    }
}

/// recvmsg with IP_RECVORIGDSTADDR -> (payload, client src, original dst)
fn recv_orig(fd: i32, buf: &mut [u8]) -> Option<(usize, SocketAddrV4, SocketAddrV4)> {
    unsafe {
        let mut src: libc::sockaddr_in = std::mem::zeroed();
        let mut cbuf = [0u8; 64];
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut _, iov_len: buf.len() };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = &mut src as *mut _ as *mut _; msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as u32;
        msg.msg_iov = &mut iov; msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut _; msg.msg_controllen = cbuf.len();
        let n = libc::recvmsg(fd, &mut msg, 0);
        if n < 0 { return None; }
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_IP && (*c).cmsg_type == libc::IP_ORIGDSTADDR {
                let d = &*(libc::CMSG_DATA(c) as *const libc::sockaddr_in);
                let dst = SocketAddrV4::new(Ipv4Addr::from(d.sin_addr.s_addr.to_ne_bytes()), u16::from_be(d.sin_port));
                let s = SocketAddrV4::new(Ipv4Addr::from(src.sin_addr.s_addr.to_ne_bytes()), u16::from_be(src.sin_port));
                return Some((n as usize, s, dst));
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
        None
    }
}

fn find_udp_socket(src: SocketAddrV4) -> Option<(u32, u64)> {
    let l = hexaddr(src);
    for line in fs::read_to_string("/proc/net/udp").ok()?.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() > 9 && f[1] == l { return Some((f[7].parse().ok()?, f[9].parse().ok()?)); }
    }
    None
}

/// SOCKS5 UDP ASSOCIATE. Returns (control tcp stream kept alive, relay addr).
fn socks5_udp_associate(up: SocketAddrV4) -> std::io::Result<(TcpStream, SocketAddrV4)> {
    let mut s = marked_connect(up, Duration::from_secs(5))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(&[5, 1, 0])?;
    let mut r = [0u8; 2]; s.read_exact(&mut r)?;
    if r != [5, 0] { return Err(std::io::Error::other("socks auth")); }
    s.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])?;
    let mut h = [0u8; 10]; s.read_exact(&mut h)?;
    if h[1] != 0 { return Err(std::io::Error::other(format!("UDP ASSOCIATE refused (reply {})", h[1]))); }
    let mut ip = Ipv4Addr::new(h[4], h[5], h[6], h[7]);
    if ip.is_unspecified() { ip = *up.ip(); }
    s.set_read_timeout(None)?;
    Ok((s, SocketAddrV4::new(ip, u16::from_be_bytes([h[8], h[9]]))))
}

type Flows = Arc<Mutex<HashMap<(SocketAddrV4, SocketAddrV4), Sender<Vec<u8>>>>>;

fn udp_flow(src: SocketAddrV4, dst: SocketAddrV4, first: Vec<u8>, rx: std::sync::mpsc::Receiver<Vec<u8>>, up: SocketAddrV4, rules: &'static [Rule], flows: Flows) {
    let (mut exe, mut pid, mut uid) = ("<unknown>".to_string(), 0u32, 0u32);
    if let Some((u, ino)) = find_udp_socket(src) {
        uid = u;
        if let Some(p) = inode_to_pid(ino) { pid = p; if let Ok(e) = fs::read_link(format!("/proc/{}/exe", p)) { exe = e.to_string_lossy().into(); } }
    }
    let (action, why) = decide(rules, &exe, dst);
    let tag = format!("GZG-UDP pid={pid} uid={uid} exe={exe} {src} -> {dst}");
    // sockets / mode
    let mut keep: Option<TcpStream> = None;
    let sock: UdpSocket;
    let mut relay: Option<SocketAddrV4> = None;
    match action {
        Action::Block => { eprintln!("{tag} => BLOCK ({why})"); flows.lock().unwrap().remove(&(src, dst)); return; }
        Action::Direct => { sock = udp_socket(false, None); eprintln!("{tag} => DIRECT ({why})"); }
        Action::Proxy => match socks5_udp_associate(up) {
            Ok((c, r)) => { keep = Some(c); relay = Some(r); sock = udp_socket(false, None); eprintln!("{tag} => PROXY via {r} ({why})"); }
            // fail-closed: no UDP support upstream => DROP, never direct
            Err(e) => { eprintln!("{tag} => PROXY FAILED-CLOSED(drop): {e} ({why})"); flows.lock().unwrap().remove(&(src, dst)); return; }
        },
    }
    sock.set_read_timeout(Some(Duration::from_millis(50))).ok();
    let reply = udp_socket(true, Some(dst)); // spoof reply source = original dst
    let send = |d: &[u8]| {
        if let Some(r) = relay {
            let mut p = vec![0, 0, 0, 1]; p.extend_from_slice(&dst.ip().octets()); p.extend_from_slice(&dst.port().to_be_bytes()); p.extend_from_slice(d);
            let _ = sock.send_to(&p, r);
        } else { let _ = sock.send_to(d, dst); }
    };
    send(&first);
    let mut last = Instant::now();
    let mut buf = vec![0u8; 65535];
    while last.elapsed() < Duration::from_secs(10) {
        while let Ok(d) = rx.try_recv() { send(&d); last = Instant::now(); }
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            let payload = if relay.is_some() { if n > 10 { &buf[10..n] } else { continue } } else { &buf[..n] };
            let _ = reply.send_to(payload, src); last = Instant::now();
        }
    }
    drop(keep);
    flows.lock().unwrap().remove(&(src, dst));
}

fn udp_loop(port: u16, up: SocketAddrV4, rules: &'static [Rule]) {
    let s = udp_socket(true, Some(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)));
    setopt(s.as_raw_fd(), libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1);
    let flows: Flows = Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65535];
    loop {
        let Some((n, src, dst)) = recv_orig(s.as_raw_fd(), &mut buf) else { continue };
        let data = buf[..n].to_vec();
        let mut g = flows.lock().unwrap();
        if let Some(tx) = g.get(&(src, dst)) { let _ = tx.send(data); continue; }
        let (tx, rx) = channel();
        g.insert((src, dst), tx);
        let f = flows.clone();
        thread::spawn(move || udp_flow(src, dst, data, rx, up, rules, f));
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 4 { eprintln!("usage: gzg-spike <listen_port> <upstream_ip:port> <rules_file> [doh_host:port]"); std::process::exit(2); }
    let port: u16 = a[1].parse().unwrap();
    let up: SocketAddrV4 = a[2].parse().unwrap();
    let rules: &'static Vec<Rule> = Box::leak(Box::new(parse_rules(&a[3])));
    let l = tproxy_listener(port);
    eprintln!("GZG listening on :{port} upstream={up} rules={} fd={}", rules.len(), l.as_raw_fd());
    thread::spawn(move || udp_loop(port, up, rules));
    if a.len() > 4 { let doh: &'static str = Box::leak(a[4].clone().into_boxed_str()); thread::spawn(move || dns_loop(5300, up, doh)); }
    for c in l.incoming().flatten() { thread::spawn(move || handle(c, up, rules)); }
}
