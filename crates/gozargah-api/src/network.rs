//! Read-only view of the machine's network for `GET /network`: interfaces and addresses (getifaddrs), IPv4 routes
//! (/proc/net/route) and the resolvers in /etc/resolv.conf. Nothing here changes anything.

use std::ffi::CStr;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::{json, Value};

fn prefix_v4(mask: u32) -> u8 {
    mask.count_ones() as u8
}

fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
}

/// `(name, address, prefix length)` for every IPv4/IPv6 address on the machine.
fn addresses() -> Vec<(String, String, u8, &'static str)> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list that we only read and then free with freeifaddrs.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` points into the list returned by getifaddrs, valid until freeifaddrs below.
        let a = unsafe { &*cur };
        cur = a.ifa_next;
        if a.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: ifa_name is a NUL-terminated C string owned by the list.
        let name = unsafe { CStr::from_ptr(a.ifa_name) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: ifa_addr was checked non-null; the family tells which sockaddr layout it has.
        let fam = i32::from(unsafe { (*a.ifa_addr).sa_family });
        if fam == libc::AF_INET {
            // SAFETY: AF_INET addresses are sockaddr_in; the netmask has the same layout when present.
            let ip = unsafe { (*(a.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr };
            let mask = if a.ifa_netmask.is_null() {
                u32::MAX
            } else {
                unsafe {
                    (*(a.ifa_netmask as *const libc::sockaddr_in))
                        .sin_addr
                        .s_addr
                }
            };
            out.push((
                name,
                Ipv4Addr::from(u32::from_be(ip)).to_string(),
                prefix_v4(u32::from_be(mask)),
                "ipv4",
            ));
        } else if fam == libc::AF_INET6 {
            // SAFETY: AF_INET6 addresses are sockaddr_in6.
            let ip = unsafe {
                (*(a.ifa_addr as *const libc::sockaddr_in6))
                    .sin6_addr
                    .s6_addr
            };
            let plen = if a.ifa_netmask.is_null() {
                128
            } else {
                let m = unsafe {
                    (*(a.ifa_netmask as *const libc::sockaddr_in6))
                        .sin6_addr
                        .s6_addr
                };
                m.iter().map(|b| b.count_ones()).sum::<u32>() as u8
            };
            out.push((name, Ipv6Addr::from(ip).to_string(), plen, "ipv6"));
        }
    }
    // SAFETY: `head` came from getifaddrs and is freed exactly once.
    unsafe { libc::freeifaddrs(head) };
    out
}

/// Interface names as the kernel reports them for THIS network namespace (if_nameindex). /sys/class/net is not used
/// for the list: inside a namespace it can still show the host's interfaces.
fn interface_names() -> Vec<String> {
    let mut out = Vec::new();
    // SAFETY: if_nameindex returns a heap array terminated by an entry with index 0 and a null name; it is only read
    // here and released with if_freenameindex.
    unsafe {
        let p = libc::if_nameindex();
        if p.is_null() {
            return out;
        }
        let mut i = p;
        while (*i).if_index != 0 && !(*i).if_name.is_null() {
            out.push(CStr::from_ptr((*i).if_name).to_string_lossy().into_owned());
            i = i.add(1);
        }
        libc::if_freenameindex(p);
    }
    out
}

pub fn interfaces() -> Vec<Value> {
    let addrs = addresses();
    let mut names = interface_names();
    names.sort();
    names
        .into_iter()
        .map(|n| {
            let base = format!("/sys/class/net/{n}");
            let state = read(&format!("{base}/operstate")).unwrap_or_else(|| "unknown".into());
            json!({
                "name": n,
                "state": state,
                "up": state == "up" || (n == "lo" && state == "unknown"),
                "mtu": read(&format!("{base}/mtu")).and_then(|v| v.parse::<u32>().ok()),
                "mac": read(&format!("{base}/address")).filter(|m| m != "00:00:00:00:00:00"),
                "kind": if n == "lo" { "loopback" } else if std::path::Path::new(&format!("{base}/wireless")).exists() { "wifi" }
                        else if std::path::Path::new(&format!("{base}/bridge")).exists() { "bridge" }
                        else if std::path::Path::new(&format!("{base}/tun_flags")).exists() { "tun" }
                        else if n.starts_with("veth") || n.starts_with("docker") { "virtual" } else { "other" },
                "addresses": addrs.iter().filter(|a| a.0 == n).map(|a| json!({"ip": a.1, "prefix": a.2, "family": a.3})).collect::<Vec<_>>(),
            })
        })
        .collect()
}

/// Parse /proc/net/route text (separate from the file read so it can be tested).
pub fn parse_routes(text: &str) -> Vec<Value> {
    let hex = |s: &str| {
        u32::from_str_radix(s, 16)
            .ok()
            .map(|v| Ipv4Addr::from(v.swap_bytes()))
    };
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 8 {
                return None;
            }
            let dest = hex(f[1])?;
            let gw = hex(f[2])?;
            let flags = u32::from_str_radix(f[3], 16).ok()?;
            let mask = hex(f[7])?;
            Some(json!({
                "destination": dest.to_string(),
                "prefix": prefix_v4(u32::from(mask)),
                "gateway": (!gw.is_unspecified()).then(|| gw.to_string()),
                "interface": f[0],
                "metric": f[6].parse::<u32>().ok(),
                "up": flags & 1 == 1,
            }))
        })
        .collect()
}

pub fn resolvers(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .collect()
}

pub fn snapshot() -> Value {
    let routes = std::fs::read_to_string("/proc/net/route")
        .map(|t| parse_routes(&t))
        .unwrap_or_default();
    let default = routes
        .iter()
        .find(|r| r["destination"] == "0.0.0.0" && r["prefix"] == 0 && r["up"] == true)
        .cloned();
    json!({
        "interfaces": interfaces(),
        "routes": routes,
        "default_route": default,
        "resolvers": std::fs::read_to_string("/etc/resolv.conf").map(|t| resolvers(&t)).unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_route() {
        let t =
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                 wlp0s20f3\t00000000\t0115A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
                 wlp0s20f3\t0015A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n";
        let r = parse_routes(t);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0]["gateway"], "192.168.21.1");
        assert_eq!(r[0]["prefix"], 0);
        assert_eq!(r[1]["destination"], "192.168.21.0");
        assert_eq!(r[1]["prefix"], 24);
        assert!(r[1]["gateway"].is_null());
    }

    #[test]
    fn parses_resolvers_and_lists_loopback() {
        assert_eq!(
            resolvers("# x\nnameserver 127.0.0.53\noptions edns0\nnameserver 1.1.1.1\n"),
            ["127.0.0.53", "1.1.1.1"]
        );
        let lo = interfaces()
            .into_iter()
            .find(|i| i["name"] == "lo")
            .expect("lo exists");
        assert!(lo["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["ip"] == "127.0.0.1" && a["prefix"] == 8));
    }
}
