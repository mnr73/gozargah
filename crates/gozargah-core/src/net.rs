//! Socket helpers: marked (bypass) sockets and transparent (TPROXY) listeners.
//! Every socket Gozargah opens toward the network carries `BYPASS_MARK`, otherwise it would be captured again (loop).

use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};

pub const BYPASS_MARK: u32 = 0x475a;
pub const CAPTURE_MARK: u32 = 0x4741;

fn setsockopt_int(fd: i32, level: i32, name: i32, val: i32) -> io::Result<()> {
    // SAFETY: valid fd owned by the caller, pointer to a live c_int of the stated size.
    let r =
        unsafe { libc::setsockopt(fd, level, name, &val as *const _ as *const libc::c_void, 4) };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn set_mark(fd: i32, mark: u32) -> io::Result<()> {
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_MARK, mark as i32)
}

fn new_tcp(addr: &SocketAddr) -> io::Result<TcpSocket> {
    let s = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    set_mark(s.as_raw_fd(), BYPASS_MARK)?;
    Ok(s)
}

/// TCP connect that is never captured. Fails with `TimedOut` after `timeout`.
pub async fn connect_marked(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let s = new_tcp(&addr)?;
    tokio::time::timeout(timeout, s.connect(addr))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect to {addr} timed out"),
            )
        })?
}

/// Unconnected UDP socket carrying the bypass mark.
pub async fn udp_marked(v6: bool) -> io::Result<UdpSocket> {
    let s = UdpSocket::bind(if v6 { "[::]:0" } else { "0.0.0.0:0" }).await?;
    set_mark(s.as_raw_fd(), BYPASS_MARK)?;
    Ok(s)
}

/// Loopback-only listeners for the internal DNS resolver. Every packet they send (the replies) carries the bypass
/// mark: without it a reply to a client whose address is not in a LAN range would be captured and TPROXY'd away.
pub fn dns_sockets(port: u16) -> io::Result<(std::net::UdpSocket, std::net::TcpListener)> {
    let udp = std::net::UdpSocket::bind(("127.0.0.1", port))?;
    set_mark(udp.as_raw_fd(), BYPASS_MARK)?;
    udp.set_nonblocking(true)?;
    let tcp = std::net::TcpListener::bind(("127.0.0.1", port))?;
    set_mark(tcp.as_raw_fd(), BYPASS_MARK)?; // accepted sockets inherit it
    tcp.set_nonblocking(true)?;
    Ok((udp, tcp))
}

/// TCP listener that accepts TPROXY-redirected connections for ANY destination address.
pub fn tproxy_tcp_listener(port: u16) -> io::Result<tokio::net::TcpListener> {
    let s = TcpSocket::new_v4()?;
    setsockopt_int(s.as_raw_fd(), libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
    // accepted (transparent) connections inherit the mark: the relay's replies to the client must not be captured
    set_mark(s.as_raw_fd(), BYPASS_MARK)?;
    s.set_reuseaddr(true)?;
    s.bind(SocketAddr::from(([0, 0, 0, 0], port)))?;
    s.listen(1024)
}

fn raw_udp(transparent: bool, bind: SocketAddrV4, recv_orig: bool) -> io::Result<UdpSocket> {
    // SAFETY: plain socket(2); ownership moves into the std socket below.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    use std::os::fd::FromRawFd;
    // SAFETY: fd is a fresh, valid, owned descriptor.
    let std_sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    set_mark(fd, BYPASS_MARK)?;
    if transparent {
        setsockopt_int(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
    }
    if recv_orig {
        setsockopt_int(fd, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1)?;
    }
    socket2::SockRef::from(&std_sock).bind(&SocketAddr::V4(bind).into())?;
    UdpSocket::from_std(std_sock)
}

/// UDP socket receiving TPROXY-redirected datagrams together with their original destination.
pub fn tproxy_udp_listener(port: u16) -> io::Result<UdpSocket> {
    raw_udp(true, SocketAddrV4::new([0, 0, 0, 0].into(), port), true)
}

/// UDP socket bound to the ORIGINAL destination, used to send replies that look like they come from the real server.
pub fn spoof_udp_socket(as_addr: SocketAddrV4) -> io::Result<UdpSocket> {
    raw_udp(true, as_addr, false)
}

/// recvmsg + IP_ORIGDSTADDR: (len, client address, original destination).
pub fn recv_orig_dst(fd: i32, buf: &mut [u8]) -> io::Result<(usize, SocketAddrV4, SocketAddrV4)> {
    // SAFETY: all structs are zero-initialised POD; pointers stay valid for the duration of the call;
    // cmsg traversal uses the libc macros on the buffer we own.
    unsafe {
        let mut src: libc::sockaddr_in = std::mem::zeroed();
        let mut cbuf = [0u8; 128];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut _,
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = &mut src as *mut _ as *mut _;
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as u32;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut _;
        msg.msg_controllen = cbuf.len();
        let n = libc::recvmsg(fd, &mut msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_IP && (*c).cmsg_type == libc::IP_ORIGDSTADDR {
                let d = std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const libc::sockaddr_in);
                let dst = SocketAddrV4::new(
                    d.sin_addr.s_addr.to_ne_bytes().into(),
                    u16::from_be(d.sin_port),
                );
                let s = SocketAddrV4::new(
                    src.sin_addr.s_addr.to_ne_bytes().into(),
                    u16::from_be(src.sin_port),
                );
                return Ok((n as usize, s, dst));
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "datagram without IP_ORIGDSTADDR (is TPROXY active?)",
        ))
    }
}

/// The address the application originally connected to, from the REDIRECT conntrack entry (`SO_ORIGINAL_DST`).
/// IPv4 only. Fails (None) on a socket that was not redirected by nat: for a TPROXY socket use `local_addr` instead.
pub fn original_dst(s: &TcpStream) -> Option<SocketAddr> {
    // SAFETY: sockaddr_in is plain data; getsockopt writes at most `len` bytes into it.
    unsafe {
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        const SO_ORIGINAL_DST: libc::c_int = 80;
        if libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            &mut sa as *mut _ as *mut _,
            &mut len,
        ) != 0
        {
            return None;
        }
        Some(SocketAddr::V4(SocketAddrV4::new(
            sa.sin_addr.s_addr.to_ne_bytes().into(),
            u16::from_be(sa.sin_port),
        )))
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
