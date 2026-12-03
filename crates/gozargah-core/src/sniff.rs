//! Domain sniffing from the first bytes of a connection: TLS ClientHello SNI and HTTP/1.x Host.
//! Used when DNS did not teach us the name (apps with their own DoH, hard-coded IPs, cached answers).
//! Limits: with ECH the SNI is the public outer name, QUIC is not parsed, and non-TLS/HTTP protocols give nothing.

#[derive(Debug, PartialEq, Eq)]
pub enum Sniff {
    Domain(String),
    /// Looks like the start of a TLS/HTTP request but more bytes are needed.
    NeedMore,
    /// Not TLS and not HTTP, or no name in it.
    None,
}

fn rd16(b: &[u8], i: usize) -> Option<usize> {
    Some(((*b.get(i)? as usize) << 8) | *b.get(i + 1)? as usize)
}

pub fn sniff(b: &[u8]) -> Sniff {
    if b.is_empty() {
        return Sniff::NeedMore;
    }
    if b[0] == 0x16 {
        return tls_sni(b);
    }
    if b[0].is_ascii_uppercase() {
        return http_host(b);
    }
    Sniff::None
}

pub fn tls_sni(b: &[u8]) -> Sniff {
    // record header: type(1)=22, version(2), length(2); handshake: type(1)=1, length(3)
    if b.len() < 5 {
        return Sniff::NeedMore;
    }
    if b[0] != 0x16 || b[1] != 3 {
        return Sniff::None;
    }
    let rec_len = match rd16(b, 3) {
        Some(l) => l,
        None => return Sniff::NeedMore,
    };
    let body = &b[5..];
    if body.len() < 4 {
        return Sniff::NeedMore;
    }
    if body[0] != 1 {
        return Sniff::None;
    }
    let need = 4 + ((body[1] as usize) << 16 | (body[2] as usize) << 8 | body[3] as usize);
    // the ClientHello may be split over several records or arrive in pieces
    if body.len() < need.min(rec_len) {
        return Sniff::NeedMore;
    }
    match parse_client_hello(&body[4..body.len().min(need)]) {
        Some(Some(d)) => Sniff::Domain(d),
        Some(None) => Sniff::None,
        None if body.len() < need => Sniff::NeedMore,
        None => Sniff::None,
    }
}

/// `Some(Some(name))`, `Some(None)` = valid hello without SNI, `None` = malformed/truncated.
fn parse_client_hello(h: &[u8]) -> Option<Option<String>> {
    let mut i = 2 + 32; // version + random
    i += 1 + *h.get(i)? as usize; // session id
    i += 2 + rd16(h, i)?; // cipher suites
    i += 1 + *h.get(i)? as usize; // compression
    let ext_len = rd16(h, i)?;
    i += 2;
    let end = i.checked_add(ext_len)?;
    let exts = h.get(i..end.min(h.len()))?;
    let mut j = 0;
    while j + 4 <= exts.len() {
        let ty = rd16(exts, j)?;
        let len = rd16(exts, j + 2)?;
        let data = exts.get(j + 4..j + 4 + len)?;
        if ty == 0 {
            // server_name_list: list length(2), then entries: type(1)=0, length(2), name
            let mut k = 2;
            while k + 3 <= data.len() {
                let nt = data[k];
                let nl = rd16(data, k + 1)?;
                let name = data.get(k + 3..k + 3 + nl)?;
                if nt == 0 {
                    let s = String::from_utf8(name.to_vec()).ok()?.to_ascii_lowercase();
                    return if valid_host(&s) {
                        Some(Some(s))
                    } else {
                        Some(None)
                    };
                }
                k += 3 + nl;
            }
            return Some(None);
        }
        j += 4 + len;
    }
    Some(None)
}

pub fn http_host(b: &[u8]) -> Sniff {
    const METHODS: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"PUT ",
        b"HEAD ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    if !METHODS.iter().any(|m| b.starts_with(m) || m.starts_with(b)) {
        return Sniff::None;
    }
    let text = String::from_utf8_lossy(&b[..b.len().min(4096)]);
    // headers end at the first empty line that is followed by "\r\n"; a trailing empty piece after the last
    // "\r\n" only means the next header has not arrived yet
    let headers_done = text.contains("\r\n\r\n");
    let mut lines = text.split("\r\n");
    lines.next(); // request line
    for l in lines {
        if l.is_empty() {
            return if headers_done {
                Sniff::None
            } else {
                Sniff::NeedMore
            };
        }
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let v = v.trim();
                let host = if let Some(r) = v.strip_prefix('[') {
                    r.split(']').next().unwrap_or("")
                } else {
                    v.rsplit_once(':')
                        .filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit()))
                        .map_or(v, |(h, _)| h)
                };
                let host = host.to_ascii_lowercase();
                return if valid_host(&host) && host.parse::<std::net::IpAddr>().is_err() {
                    Sniff::Domain(host)
                } else {
                    Sniff::None
                };
            }
        }
    }
    Sniff::NeedMore
}

fn valid_host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        })
        && s.parse::<std::net::IpAddr>().is_err()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal valid TLS 1.2-style ClientHello with an SNI extension.
    pub fn client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut ext = Vec::new();
        if let Some(n) = sni {
            let mut sn = vec![0u8];
            sn.extend_from_slice(&(n.len() as u16).to_be_bytes());
            sn.extend_from_slice(n.as_bytes());
            let mut list = (sn.len() as u16).to_be_bytes().to_vec();
            list.extend_from_slice(&sn);
            ext.extend_from_slice(&[0, 0]);
            ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
            ext.extend_from_slice(&list);
        }
        ext.extend_from_slice(&[0, 0x2b, 0, 3, 2, 3, 4]); // supported_versions, as noise after/before
        let mut h = vec![3, 3];
        h.extend_from_slice(&[7u8; 32]);
        h.push(0); // session id
        h.extend_from_slice(&[0, 4, 0x13, 1, 0xc0, 0x2f]); // 2 suites
        h.extend_from_slice(&[1, 0]); // compression
        h.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        h.extend_from_slice(&ext);
        let mut hs = vec![1, 0, (h.len() >> 8) as u8, h.len() as u8];
        hs.extend_from_slice(&h);
        let mut rec = vec![0x16, 3, 1];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extracts_sni_and_lowercases() {
        assert_eq!(
            sniff(&client_hello(Some("WWW.Example.com"))),
            Sniff::Domain("www.example.com".into())
        );
    }

    #[test]
    fn hello_without_sni_or_with_ip_sni_gives_none() {
        assert_eq!(sniff(&client_hello(None)), Sniff::None);
        assert_eq!(sniff(&client_hello(Some("1.2.3.4"))), Sniff::None);
    }

    #[test]
    fn partial_data_asks_for_more_and_never_panics_on_any_prefix() {
        let full = client_hello(Some("a.example.org"));
        for cut in 0..full.len() {
            assert!(
                !matches!(sniff(&full[..cut]), Sniff::Domain(_)),
                "domain from truncated hello at {cut}"
            );
        }
        assert_eq!(sniff(&full[..3]), Sniff::NeedMore);
        assert_eq!(sniff(&full[..full.len() - 10]), Sniff::NeedMore);
        assert_eq!(sniff(&full), Sniff::Domain("a.example.org".into()));
    }

    #[test]
    fn hostile_input_is_rejected_quietly() {
        assert_eq!(sniff(&[]), Sniff::NeedMore);
        assert_eq!(
            sniff(&[0x16, 3, 1, 0xff, 0xff, 1, 0xff, 0xff, 0xff]),
            Sniff::NeedMore
        );
        assert_eq!(sniff(b"SSH-2.0-OpenSSH_9.6\r\n"), Sniff::None);
        assert_eq!(sniff(&[0u8; 64]), Sniff::None);
        // random garbage after a valid TLS prefix must not panic
        let mut g = client_hello(Some("x.test"));
        for i in 5..g.len() {
            let keep = g[i];
            g[i] = 0xff;
            let _ = sniff(&g);
            g[i] = keep;
        }
    }

    #[test]
    fn http_host_header() {
        assert_eq!(
            sniff(b"GET / HTTP/1.1\r\nHost: Example.COM\r\nUser-Agent: x\r\n\r\n"),
            Sniff::Domain("example.com".into())
        );
        assert_eq!(
            sniff(b"GET / HTTP/1.1\r\nhost: example.com:8080\r\n\r\n"),
            Sniff::Domain("example.com".into())
        );
        assert_eq!(sniff(b"GET / HTTP/1.1\r\nAccept: */*\r\n"), Sniff::NeedMore);
        assert_eq!(sniff(b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n"), Sniff::None);
        assert_eq!(
            sniff(b"GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n"),
            Sniff::None
        );
        assert_eq!(sniff(b"GE"), Sniff::NeedMore);
        assert_eq!(sniff(b"GXT / HTTP/1.1\r\n"), Sniff::None);
        assert_eq!(
            sniff(b"GET / HTTP/1.1\r\nHost: bad host\r\n\r\n"),
            Sniff::None
        );
    }
}
