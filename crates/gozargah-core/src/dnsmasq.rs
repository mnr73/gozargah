//! Read the part of a dnsmasq configuration that Gozargah can do itself.
//!
//! Understood: `address=/name/ip` (a fixed answer; `address=/name/#` or no address blocks the name), `server=ip`
//! (a plain upstream), `server=/domain/ip` (an upstream for one domain). Everything else (`cache-size`, `dnssec`,
//! `conf-file`, ...) is listed back as not imported, so nothing is silently dropped.

use std::net::IpAddr;

use crate::model::{clean_dns_name, parse_upstream, DnsRecord, DnsServerRule};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Imported {
    pub upstreams: Vec<String>,
    pub records: Vec<DnsRecord>,
    pub server_rules: Vec<DnsServerRule>,
    /// `(line number, the line, why)` for each line that was not turned into something.
    pub skipped: Vec<(usize, String, String)>,
}

pub fn parse(text: &str) -> Imported {
    let mut out = Imported::default();
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        let skip = |out: &mut Imported, why: &str| {
            out.skipped.push((n, line.to_string(), why.to_string()))
        };
        let Some((key, value)) = line.split_once('=') else {
            skip(&mut out, "a switch Gozargah does not use");
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match key {
            "address" => match domain_and_rest(value) {
                Some((domain, ips)) => {
                    let mut list = vec![];
                    let mut ok = true;
                    for p in ips
                        .split(',')
                        .map(str::trim)
                        .filter(|p| !p.is_empty() && *p != "#")
                    {
                        match p.parse::<IpAddr>() {
                            Ok(ip) => list.push(ip),
                            Err(_) => ok = false,
                        }
                    }
                    if !ok {
                        skip(&mut out, "not an IP address");
                    } else if let Some(r) = out.records.iter_mut().find(|r| r.name == domain) {
                        r.ips.extend(list); // dnsmasq allows the same name on several lines
                    } else {
                        out.records.push(DnsRecord {
                            name: domain,
                            ips: list,
                            enabled: true,
                        });
                    }
                }
                None => skip(&mut out, "not a valid address= line"),
            },
            "server" | "local" => match domain_and_rest(value) {
                Some((domain, servers)) => {
                    let list: Vec<String> = servers
                        .split(',')
                        .map(|s| s.trim().replace('#', ":"))
                        .filter(|s| !s.is_empty())
                        .collect();
                    if list.is_empty() || list.iter().any(|s| parse_upstream(s).is_none()) {
                        skip(&mut out, "not an IP address");
                    } else if let Some(r) = out.server_rules.iter_mut().find(|r| r.domain == domain)
                    {
                        r.servers.extend(list);
                    } else {
                        out.server_rules.push(DnsServerRule {
                            domain,
                            servers: list,
                            enabled: true,
                        });
                    }
                }
                None => {
                    let s = value.replace('#', ":");
                    if parse_upstream(&s).is_some() {
                        out.upstreams.push(s);
                    } else {
                        skip(&mut out, "not an IP address");
                    }
                }
            },
            _ => skip(&mut out, "a setting Gozargah does not use"),
        }
    }
    out
}

/// A comment starts at a `#` that begins the line or follows a space; `1.2.3.4#5353` keeps its `#` (it is the port).
fn strip_comment(line: &str) -> &str {
    let b = line.as_bytes();
    for (i, c) in b.iter().enumerate() {
        if *c == b'#' && (i == 0 || b[i - 1].is_ascii_whitespace()) {
            return &line[..i];
        }
    }
    line
}

/// `/domain/rest` -> (cleaned domain, rest). `None` when the value does not start with a slash-wrapped domain.
fn domain_and_rest(v: &str) -> Option<(String, &str)> {
    let v = v.strip_prefix('/')?;
    let (d, rest) = v.split_once('/')?;
    Some((clean_dns_name(d)?, rest))
}

/// The same data in dnsmasq's own words, so what is shown can be copied back into a dnsmasq file.
pub fn render(upstreams: &[String], records: &[DnsRecord], rules: &[DnsServerRule]) -> String {
    let mut s = String::new();
    for u in upstreams {
        s.push_str(&format!(
            "server={}\n",
            u.replace(':', "#").replace("[", "").replace("]", "")
        ));
    }
    for r in rules.iter().filter(|r| r.enabled) {
        for sv in &r.servers {
            s.push_str(&format!("server=/{}/{}\n", r.domain, sv));
        }
    }
    for r in records.iter().filter(|r| r.enabled) {
        if r.ips.is_empty() {
            s.push_str(&format!("address=/{}/#\n", r.name));
        }
        for ip in &r.ips {
            s.push_str(&format!("address=/{}/{ip}\n", r.name));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: &str =
        "cache-size=100000\ndnssec\nconf-file=/usr/share/dnsmasq-base/trust-anchors.conf\n\
        address=/shivadev.ir/158.58.184.98\naddress=/api.kavenegar.com/46.102.138.125\n\
        # server=/google.com/185.51.200.2\nserver=78.109.200.159\nserver=8.8.8.8\n";

    #[test]
    fn the_real_server_file_is_understood_and_the_rest_is_reported_not_dropped() {
        let i = parse(REAL);
        assert_eq!(i.upstreams, vec!["78.109.200.159", "8.8.8.8"]);
        assert_eq!(i.records.len(), 2);
        assert_eq!(i.records[1].name, "api.kavenegar.com");
        assert_eq!(
            i.records[1].ips,
            vec!["46.102.138.125".parse::<IpAddr>().unwrap()]
        );
        let skipped: Vec<_> = i.skipped.iter().map(|s| s.1.as_str()).collect();
        assert_eq!(
            skipped,
            vec![
                "cache-size=100000",
                "dnssec",
                "conf-file=/usr/share/dnsmasq-base/trust-anchors.conf"
            ]
        );
        assert_eq!(i.skipped[0].0, 1, "the line number is the file's own");
    }

    #[test]
    fn per_domain_servers_blocks_ports_and_repeated_names_follow_dnsmasq() {
        let i = parse(
            "server=/corp.test/10.0.0.53\nserver=/corp.test/10.0.0.54#5353\naddress=/ads.test/#\n\
             address=/two.test/192.0.2.1\naddress=/two.test/2001:db8::1\naddress=/bad.test/not-an-ip\nserver=dns.google\n",
        );
        assert_eq!(i.server_rules.len(), 1);
        assert_eq!(
            i.server_rules[0].servers,
            vec!["10.0.0.53", "10.0.0.54:5353"]
        );
        assert!(
            i.records[0].ips.is_empty(),
            "# means the name does not exist"
        );
        assert_eq!(
            i.records[1].ips.len(),
            2,
            "two lines for one name are one record"
        );
        assert_eq!(i.skipped.len(), 2, "{:?}", i.skipped);
        assert!(i.skipped.iter().all(|s| s.2.contains("IP")));
    }

    #[test]
    fn what_is_shown_can_be_read_back_unchanged() {
        let i = parse("server=1.1.1.1#5353\nserver=/corp.test/10.0.0.53\naddress=/a.test/192.0.2.1\naddress=/b.test/#\n");
        let text = render(&i.upstreams, &i.records, &i.server_rules);
        let back = parse(&text);
        assert_eq!(
            (back.upstreams, back.records, back.server_rules),
            (i.upstreams, i.records, i.server_rules)
        );
        assert!(back.skipped.is_empty());
    }
}
