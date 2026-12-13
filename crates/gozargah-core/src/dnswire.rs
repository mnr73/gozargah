//! DNS wire format helpers (RFC 1035): only what the resolver needs. Pure and tested.
//! Parsing never trusts lengths: every read is bounds-checked and compression loops are capped.

use std::net::IpAddr;

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_OPT: u16 = 41;
pub const CLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    /// Lower-cased, without the trailing dot.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Byte offset just after the question section.
    pub question_end: usize,
}

fn be16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}
fn be32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *b.get(i)?,
        *b.get(i + 1)?,
        *b.get(i + 2)?,
        *b.get(i + 3)?,
    ]))
}

/// Read a (possibly compressed) name starting at `i`. Returns the name and the offset after it in the ORIGINAL position.
pub fn read_name(m: &[u8], mut i: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let l = *m.get(i)? as usize;
        if l == 0 {
            return Some((out, end.unwrap_or(i + 1)));
        }
        if l & 0xC0 == 0xC0 {
            let ptr = ((l & 0x3F) << 8) | *m.get(i + 1)? as usize;
            end.get_or_insert(i + 2);
            jumps += 1;
            if jumps > 16 || ptr >= m.len() {
                return None;
            }
            i = ptr;
            continue;
        }
        if l & 0xC0 != 0 || l > 63 {
            return None;
        }
        let label = m.get(i + 1..i + 1 + l)?;
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
        if out.len() > 253 {
            return None;
        }
        i += 1 + l;
    }
}

fn skip_name(m: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let l = *m.get(i)? as usize;
        if l == 0 {
            return Some(i + 1);
        }
        if l & 0xC0 == 0xC0 {
            m.get(i + 1)?;
            return Some(i + 2);
        }
        if l & 0xC0 != 0 {
            return None;
        }
        i += 1 + l;
    }
}

/// Parse the header and the first question of a query/response. Only standard queries with one question.
pub fn parse_query(m: &[u8]) -> Option<Query> {
    if m.len() < 12 || be16(m, 4)? != 1 {
        return None;
    }
    let opcode = (m[2] >> 3) & 0x0F;
    if opcode != 0 {
        return None;
    }
    let (name, i) = read_name(m, 12)?;
    let qtype = be16(m, i)?;
    let qclass = be16(m, i + 2)?;
    Some(Query {
        id: be16(m, 0)?,
        name,
        qtype,
        qclass,
        question_end: i + 4,
    })
}

pub fn is_response(m: &[u8]) -> bool {
    m.len() >= 3 && m[2] & 0x80 != 0
}

pub fn rcode(m: &[u8]) -> Option<u8> {
    m.get(3).map(|b| b & 0x0F)
}

pub fn set_id(m: &mut [u8], id: u16) {
    if m.len() >= 2 {
        m[..2].copy_from_slice(&id.to_be_bytes());
    }
}

/// A reply that only copies the question: `rcode` set, no records. Keeps RD, sets RA and QR.
pub fn empty_reply(q: &[u8], rcode: u8) -> Vec<u8> {
    let qend = parse_query(q)
        .map(|p| p.question_end)
        .unwrap_or(q.len().min(12));
    let mut r = q[..qend.min(q.len())].to_vec();
    if r.len() < 12 {
        r.resize(12, 0);
    }
    r[2] = 0x80 | (q.get(2).copied().unwrap_or(0) & 0x01); // QR + RD copy, opcode 0, AA/TC 0
    r[3] = 0x80 | (rcode & 0x0F); // RA + rcode
    r[6..12].fill(0); // AN/NS/AR = 0
    r
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub ip: Option<IpAddr>,
    pub cname: Option<String>,
}

/// Answer-section records (A/AAAA/CNAME decoded). Records of other types are returned without payload.
pub fn answers(m: &[u8]) -> Option<Vec<Record>> {
    let q = parse_query(m)?;
    let an = be16(m, 6)? as usize;
    let mut i = q.question_end;
    let mut out = Vec::new();
    for _ in 0..an {
        let (name, ni) = read_name(m, i)?;
        let rtype = be16(m, ni)?;
        let ttl = be32(m, ni + 4)?;
        let rdlen = be16(m, ni + 8)? as usize;
        let rd = ni + 10;
        let data = m.get(rd..rd + rdlen)?;
        let mut rec = Record {
            name,
            rtype,
            ttl,
            ip: None,
            cname: None,
        };
        match rtype {
            TYPE_A if rdlen == 4 => {
                rec.ip = Some(IpAddr::from([data[0], data[1], data[2], data[3]]))
            }
            TYPE_AAAA if rdlen == 16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(data);
                rec.ip = Some(IpAddr::from(a));
            }
            TYPE_CNAME => rec.cname = read_name(m, rd).map(|(n, _)| n),
            _ => {}
        }
        out.push(rec);
        i = rd + rdlen;
    }
    Some(out)
}

/// Smallest TTL among all records of the answer/authority/additional sections (OPT excluded).
pub fn min_ttl(m: &[u8]) -> Option<u32> {
    let mut best: Option<u32> = None;
    walk_records(m, |_, ttl_pos, rtype| {
        if rtype != TYPE_OPT {
            let t = be32(m, ttl_pos)?;
            best = Some(best.map_or(t, |b| b.min(t)));
        }
        Some(())
    })?;
    best
}

/// Subtract `elapsed` seconds from every TTL (floor at 1) so cached answers age correctly.
pub fn age_ttls(m: &mut [u8], elapsed: u32) -> Option<()> {
    let mut positions = Vec::new();
    walk_records(m, |_, ttl_pos, rtype| {
        if rtype != TYPE_OPT {
            positions.push(ttl_pos);
        }
        Some(())
    })?;
    for p in positions {
        let t = u32::from_be_bytes(m[p..p + 4].try_into().ok()?);
        m[p..p + 4].copy_from_slice(&t.saturating_sub(elapsed).max(1).to_be_bytes());
    }
    Some(())
}

fn walk_records(m: &[u8], mut f: impl FnMut(usize, usize, u16) -> Option<()>) -> Option<()> {
    let q = parse_query(m)?;
    let total = be16(m, 6)? as usize + be16(m, 8)? as usize + be16(m, 10)? as usize;
    let mut i = q.question_end;
    for _ in 0..total {
        let ni = skip_name(m, i)?;
        let rtype = be16(m, ni)?;
        let rdlen = be16(m, ni + 8)? as usize;
        f(i, ni + 4, rtype)?;
        i = ni + 10 + rdlen;
        if i > m.len() {
            return None;
        }
    }
    Some(())
}

/// A reply carrying one A record for the question (used for the local canary name).
pub fn a_reply(q: &[u8], ip: std::net::Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut r = empty_reply(q, RCODE_NOERROR);
    r[7] = 1; // ANCOUNT
    r.extend_from_slice(&[0xC0, 0x0C]);
    r.extend_from_slice(&TYPE_A.to_be_bytes());
    r.extend_from_slice(&CLASS_IN.to_be_bytes());
    r.extend_from_slice(&ttl.to_be_bytes());
    r.extend_from_slice(&[0, 4]);
    r.extend_from_slice(&ip.octets());
    r
}

/// A reply that carries `ips` as A (type 1) or AAAA (type 28) records, whichever the question asked for. Addresses of
/// the other family are left out; when none is left the reply is NOERROR with no records ("this name has no such
/// address"), which is what a resolver says for a type it has nothing for.
pub fn ip_reply(q: &[u8], qtype: u16, ips: &[std::net::IpAddr], ttl: u32) -> Vec<u8> {
    let mut r = empty_reply(q, RCODE_NOERROR);
    let mut n: u16 = 0;
    for ip in ips {
        let (rtype, data): (u16, Vec<u8>) = match (qtype, ip) {
            (TYPE_A, IpAddr::V4(v)) => (TYPE_A, v.octets().to_vec()),
            (TYPE_AAAA, IpAddr::V6(v)) => (TYPE_AAAA, v.octets().to_vec()),
            _ => continue,
        };
        r.extend_from_slice(&[0xC0, 0x0C]);
        r.extend_from_slice(&rtype.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&(data.len() as u16).to_be_bytes());
        r.extend_from_slice(&data);
        n += 1;
    }
    r[6..8].copy_from_slice(&n.to_be_bytes());
    r
}

/// Did the server cut this reply short (TC bit)? The client is meant to ask again over TCP.
pub fn is_truncated(m: &[u8]) -> bool {
    m.get(2).is_some_and(|b| b & 0x02 != 0)
}

/// Set the TC bit and cut the reply down to header + question (the client retries over TCP).
pub fn truncate_reply(r: &[u8]) -> Vec<u8> {
    let end = parse_query(r)
        .map(|q| q.question_end)
        .unwrap_or(12.min(r.len()));
    let mut t = r[..end.min(r.len())].to_vec();
    if t.len() >= 12 {
        t[2] |= 0x02; // TC
        t[6..12].fill(0);
    }
    t
}

/// Build a standard query (used by tests and the leak test).
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut m = vec![
        (id >> 8) as u8,
        id as u8,
        0x01,
        0x00,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    for label in name.trim_end_matches('.').split('.') {
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.push(0);
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&CLASS_IN.to_be_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Response for `name` with one A record (compressed name pointer), ttl 300.
    fn a_response(name: &str, ip: [u8; 4], ttl: u32) -> Vec<u8> {
        let mut m = build_query(0x1234, name, TYPE_A);
        m[2] = 0x81;
        m[3] = 0x80;
        m[7] = 1; // ANCOUNT
        m.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        m.extend_from_slice(&ttl.to_be_bytes());
        m.extend_from_slice(&[0, 4]);
        m.extend_from_slice(&ip);
        m
    }

    #[test]
    fn parses_query_and_lowercases() {
        let q = parse_query(&build_query(7, "WWW.Example.COM.", TYPE_AAAA)).unwrap();
        assert_eq!(
            (q.id, q.name.as_str(), q.qtype, q.qclass),
            (7, "www.example.com", TYPE_AAAA, CLASS_IN)
        );
    }

    #[test]
    fn rejects_garbage_without_panicking() {
        assert!(parse_query(&[]).is_none());
        assert!(parse_query(&[0; 11]).is_none());
        let mut q = build_query(1, "a.b", 1);
        q[5] = 2; // QDCOUNT 2: unsupported
        assert!(parse_query(&q).is_none());
        let mut q = build_query(1, "a.b", 1);
        q.truncate(q.len() - 3);
        assert!(parse_query(&q).is_none());
        // compression pointer loop
        let mut loopy = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12];
        loopy.extend_from_slice(&[0, 1, 0, 1]);
        assert!(parse_query(&loopy).is_none());
        // opcode != 0
        let mut q = build_query(1, "a.b", 1);
        q[2] |= 0x28;
        assert!(parse_query(&q).is_none());
        // label length 0x80 (reserved bits)
        let mut bad = build_query(1, "a.b", 1);
        bad[12] = 0x80;
        assert!(parse_query(&bad).is_none());
    }

    #[test]
    fn answers_decode_a_and_cname_and_aaaa() {
        let r = a_response("example.com", [93, 184, 216, 34], 300);
        let a = answers(&r).unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(
            (a[0].name.as_str(), a[0].ttl, a[0].ip),
            ("example.com", 300, Some("93.184.216.34".parse().unwrap()))
        );
        assert_eq!(min_ttl(&r), Some(300));

        // CNAME to target.test then AAAA
        let mut m = build_query(9, "www.example.com", TYPE_A);
        m[2] = 0x81;
        m[3] = 0x80;
        m[7] = 2;
        let cname_target = [
            6, b't', b'a', b'r', b'g', b'e', b't', 4, b't', b'e', b's', b't', 0,
        ];
        m.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60]);
        m.extend_from_slice(&[0, cname_target.len() as u8]);
        let target_off = m.len();
        m.extend_from_slice(&cname_target);
        m.extend_from_slice(&[0xC0, target_off as u8, 0, 28, 0, 1, 0, 0, 0, 30, 0, 16]);
        m.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let a = answers(&m).unwrap();
        assert_eq!(a[0].cname.as_deref(), Some("target.test"));
        assert_eq!(a[1].name, "target.test");
        assert_eq!(a[1].ip, Some("2001:db8::1".parse().unwrap()));
        assert_eq!(min_ttl(&m), Some(30));
    }

    #[test]
    fn ttl_aging_floors_at_one_and_keeps_structure() {
        let mut r = a_response("example.com", [1, 2, 3, 4], 300);
        age_ttls(&mut r, 100).unwrap();
        assert_eq!(min_ttl(&r), Some(200));
        age_ttls(&mut r, 5000).unwrap();
        assert_eq!(min_ttl(&r), Some(1));
        assert_eq!(answers(&r).unwrap()[0].ip, Some("1.2.3.4".parse().unwrap()));
    }

    #[test]
    fn empty_reply_copies_question_and_sets_rcode() {
        let q = build_query(0xBEEF, "blocked.test", TYPE_A);
        for rc in [RCODE_SERVFAIL, RCODE_NXDOMAIN, RCODE_NOERROR, RCODE_REFUSED] {
            let r = empty_reply(&q, rc);
            assert!(is_response(&r));
            assert_eq!(rcode(&r), Some(rc));
            let p = parse_query(&r).unwrap();
            assert_eq!((p.id, p.name.as_str()), (0xBEEF, "blocked.test"));
            assert_eq!(&r[6..12], &[0; 6]);
            assert_eq!(r[3] & 0x80, 0x80); // RA
            assert_eq!(r[2] & 1, 1); // RD copied
        }
        // garbage in: still a 12-byte header out, never a panic
        assert_eq!(empty_reply(&[1, 2, 3], RCODE_FORMERR).len(), 12);
    }

    #[test]
    fn a_reply_and_truncation() {
        let q = build_query(0x4242, "gzg-canary-1.gozargah.test", TYPE_A);
        let r = a_reply(&q, "127.0.0.1".parse().unwrap(), 0);
        assert_eq!(rcode(&r), Some(RCODE_NOERROR));
        let a = answers(&r).unwrap();
        assert_eq!((a.len(), a[0].ip), (1, Some("127.0.0.1".parse().unwrap())));
        assert_eq!(parse_query(&r).unwrap().id, 0x4242);
        let big = a_response("example.com", [1, 2, 3, 4], 60);
        let t = truncate_reply(&big);
        assert_eq!(t[2] & 0x02, 0x02);
        assert_eq!(&t[6..12], &[0; 6]);
        assert!(parse_query(&t).is_some());
    }

    #[test]
    fn set_id_works() {
        let mut r = a_response("a.b", [1, 1, 1, 1], 10);
        set_id(&mut r, 0xABCD);
        assert_eq!(parse_query(&r).unwrap().id, 0xABCD);
    }
}
