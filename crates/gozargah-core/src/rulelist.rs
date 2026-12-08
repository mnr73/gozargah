//! Bulk import of rules from pasted text. Pure: no I/O, so every rule of the format has a unit test.
//!
//! One entry per line:
//!
//! ```text
//! # comments and blank lines are ignored
//! *.digikala.com        direct        <- the domain and every sub-domain
//! cdn.example.com       proxy:abc     <- exactly this name
//! 192.168.10.1          direct        <- one address
//! 10.20.0.0/16          block         <- a range
//! ```
//!
//! The destination is the last word. When the whole paste has ONE destination, lines may omit it and the caller
//! supplies a default (`parse(text, Some(default))`): that is the "paste a list of domains, make them all direct" case.
//!
//! A pattern with a `*` in the middle or in a place other than a leading `*.` is a glob on the host name.

use std::net::IpAddr;

use ipnet::IpNet;

use crate::model::{Action, Matcher};

/// One parsed line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// 1-based line number in the pasted text, for messages.
    pub line: usize,
    pub matcher: Matcher,
    /// `None` = "use the default of the whole paste".
    pub action: Option<Action>,
    /// The text of the pattern as typed (shown in the preview).
    pub pattern: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineError {
    pub line: usize,
    pub text: String,
    pub why: String,
}

impl std::fmt::Display for LineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {} ({:?})", self.line, self.why, self.text)
    }
}

/// Why the number of entries is bounded: a paste is read into memory and turned into rules, one by one.
pub const MAX_ENTRIES: usize = 50_000;

/// A destination word: `direct`, `block`, `proxy:<id>` or `profile:<id>`.
pub fn parse_destination(s: &str) -> Result<Action, String> {
    match s {
        "direct" => Ok(Action::Direct),
        "block" => Ok(Action::Block),
        o => {
            if let Some(id) = o.strip_prefix("proxy:").filter(|i| !i.is_empty()) {
                Ok(Action::Proxy {
                    proxy_id: id.into(),
                })
            } else if let Some(id) = o.strip_prefix("profile:").filter(|i| !i.is_empty()) {
                Ok(Action::Profile {
                    profile_id: id.into(),
                })
            } else {
                Err(format!(
                    "destination must be direct, block, proxy:<id> or profile:<id>, not {o:?}"
                ))
            }
        }
    }
}

/// What kind of thing a pattern is.
fn matcher_for(pattern: &str) -> Result<Matcher, String> {
    if pattern.contains('/') {
        return pattern
            .parse::<IpNet>()
            .map(|cidr| Matcher::Cidr { cidr })
            .map_err(|_| "not a valid address range (example: 10.0.0.0/8)".into());
    }
    if let Ok(ip) = pattern.parse::<IpAddr>() {
        return Ok(Matcher::Ip { ip });
    }
    // anything made only of digits and dots is an IP the user mistyped, not a host name
    if pattern.chars().all(|c| c.is_ascii_digit() || c == '.') && pattern.contains('.') {
        return Err("not a valid IP address".into());
    }
    if pattern.chars().any(char::is_whitespace) {
        return Err("a pattern cannot contain spaces".into());
    }
    let lower = pattern.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("*.") {
        // `*.example.com` = the domain and every sub-domain. A second `*` is not a suffix any more.
        if rest.is_empty() || rest.contains('*') {
            return Err("only a leading *. is understood here".into());
        }
        valid_host(rest)?;
        return Ok(Matcher::DomainSuffix {
            suffix: rest.into(),
        });
    }
    if lower.contains('*') || lower.contains('?') {
        return Err("wildcards are only supported as a leading *. (all sub-domains)".into());
    }
    valid_host(&lower)?;
    Ok(Matcher::DomainExact { domain: lower })
}

fn valid_host(h: &str) -> Result<(), String> {
    let h = h.strip_suffix('.').unwrap_or(h);
    if h.is_empty() || h.len() > 253 {
        return Err("empty or too long".into());
    }
    for label in h.split('.') {
        let ok = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !ok {
            return Err(format!("{label:?} is not a valid name part"));
        }
    }
    Ok(())
}

/// Parse a paste. Returns every entry, or EVERY problem found: nothing is partially accepted.
pub fn parse(text: &str, default: Option<&Action>) -> Result<Vec<Entry>, Vec<LineError>> {
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        // a comment may follow an entry
        let body = raw.split('#').next().unwrap_or("").trim();
        if body.is_empty() {
            continue;
        }
        let mut words = body.split_whitespace();
        let pattern = words.next().unwrap_or_default();
        let dest = words.next();
        if words.next().is_some() {
            errors.push(LineError {
                line,
                text: raw.trim().into(),
                why: "too many words: a line is a pattern and, optionally, a destination".into(),
            });
            continue;
        }
        let action = match dest.map(parse_destination) {
            Some(Ok(a)) => Some(a),
            Some(Err(why)) => {
                errors.push(LineError {
                    line,
                    text: raw.trim().into(),
                    why,
                });
                continue;
            }
            None if default.is_some() => None,
            None => {
                errors.push(LineError {
                    line,
                    text: raw.trim().into(),
                    why: "no destination on this line and none chosen for the whole list".into(),
                });
                continue;
            }
        };
        match matcher_for(pattern) {
            Ok(matcher) => {
                // the same pattern twice with the same destination is harmless; with a different one the user
                // meant something else, and "first one wins" would hide that
                let key = format!("{matcher:?}");
                if !seen.insert(key) {
                    errors.push(LineError {
                        line,
                        text: raw.trim().into(),
                        why: "this pattern appears twice in the list".into(),
                    });
                    continue;
                }
                entries.push(Entry {
                    line,
                    matcher,
                    action,
                    pattern: pattern.into(),
                });
            }
            Err(why) => errors.push(LineError {
                line,
                text: raw.trim().into(),
                why,
            }),
        }
        if entries.len() > MAX_ENTRIES {
            errors.push(LineError {
                line,
                text: String::new(),
                why: format!("more than {MAX_ENTRIES} entries"),
            });
            break;
        }
    }
    if errors.is_empty() {
        Ok(entries)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(t: &str) -> Vec<Entry> {
        parse(t, Some(&Action::Direct)).unwrap()
    }
    fn err(t: &str) -> Vec<LineError> {
        parse(t, Some(&Action::Direct)).unwrap_err()
    }

    #[test]
    fn the_four_kinds_of_pattern() {
        let e = ok("*.digikala.com\ncdn.example.com\n192.168.10.1\n10.20.0.0/16\n");
        assert_eq!(
            e.iter().map(|x| x.matcher.clone()).collect::<Vec<_>>(),
            vec![
                Matcher::DomainSuffix {
                    suffix: "digikala.com".into()
                },
                Matcher::DomainExact {
                    domain: "cdn.example.com".into()
                },
                Matcher::Ip {
                    ip: "192.168.10.1".parse().unwrap()
                },
                Matcher::Cidr {
                    cidr: "10.20.0.0/16".parse().unwrap()
                },
            ]
        );
        assert!(
            e.iter().all(|x| x.action.is_none()),
            "no destination typed: the paste default applies"
        );
    }

    #[test]
    fn a_line_can_carry_its_own_destination() {
        let e = ok("a.com direct\nb.com proxy:p1\nc.com block\nd.com profile:abroad\n");
        let a: Vec<_> = e.iter().map(|x| x.action.clone().unwrap()).collect();
        assert_eq!(
            a,
            vec![
                Action::Direct,
                Action::Proxy {
                    proxy_id: "p1".into()
                },
                Action::Block,
                Action::Profile {
                    profile_id: "abroad".into()
                },
            ]
        );
    }

    #[test]
    fn comments_blank_lines_case_and_crlf_are_ignored() {
        let e = ok("# my list\r\n\r\nExample.COM   # trailing comment\r\n   *.Shop.IR\r\n");
        assert_eq!(e.len(), 2);
        assert_eq!(
            e[0].matcher,
            Matcher::DomainExact {
                domain: "example.com".into()
            }
        );
        assert_eq!(
            e[1].matcher,
            Matcher::DomainSuffix {
                suffix: "shop.ir".into()
            }
        );
        assert_eq!(
            (e[0].line, e[1].line),
            (3, 4),
            "line numbers count the ignored lines"
        );
    }

    #[test]
    fn every_problem_is_reported_and_nothing_is_accepted() {
        let errs = err("good.com\nbad name.com\n300.1.1.1\n*.*.ir\na*b.com\n10.0.0.0/99\nx.com proxy:\ny.com direct extra\n");
        let lines: Vec<usize> = errs.iter().map(|e| e.line).collect();
        assert_eq!(
            lines,
            vec![2, 3, 4, 5, 6, 7, 8],
            "line 1 is fine, the other seven are each named"
        );
        // "bad name.com" is a pattern `bad` and a destination `name.com`: the destination is what is wrong
        assert!(
            errs[0].why.contains("destination must be"),
            "{}",
            errs[0].why
        );
        assert!(errs[1].why.contains("IP"), "{}", errs[1].why);
        assert!(errs[2].why.contains("leading"), "{}", errs[2].why);
        assert!(errs[3].why.contains("wildcards"), "{}", errs[3].why);
        assert!(errs[4].why.contains("range"), "{}", errs[4].why);
        assert!(
            errs[5].why.contains("destination must be"),
            "{}",
            errs[5].why
        );
        assert!(errs[6].why.contains("too many words"), "{}", errs[6].why);
    }

    #[test]
    fn a_pattern_listed_twice_is_an_error_not_a_silent_first_wins() {
        let errs = err("a.com\nb.com\nA.com\n");
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].line, 3);
        assert!(errs[0].why.contains("twice"));
    }

    #[test]
    fn without_a_destination_anywhere_it_is_an_error() {
        let errs = parse("a.com\nb.com direct\n", None).unwrap_err();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].line, 1);
        assert!(parse("a.com direct\nb.com block\n", None).is_ok());
    }

    #[test]
    fn a_whole_pasted_list_of_domains_is_one_paste_one_destination() {
        let mut t = String::new();
        for i in 0..1500 {
            t.push_str(&format!("*.site{i}.ir\n"));
        }
        let e = parse(&t, Some(&Action::Direct)).unwrap();
        assert_eq!(e.len(), 1500);
    }

    #[test]
    fn the_size_limit_is_enforced() {
        let t: String = (0..=MAX_ENTRIES).map(|i| format!("h{i}.test\n")).collect();
        let errs = parse(&t, Some(&Action::Direct)).unwrap_err();
        assert!(errs.iter().any(|e| e.why.contains("more than")));
    }

    #[test]
    fn tricky_names() {
        assert!(parse("-bad.com\n", Some(&Action::Direct)).is_err());
        assert!(
            parse("under_score.example.com\n", Some(&Action::Direct)).is_ok(),
            "underscores occur in real DNS names"
        );
        assert!(parse("*.\n", Some(&Action::Direct)).is_err());
        assert!(
            parse("example.com.\n", Some(&Action::Direct)).is_ok(),
            "a trailing dot is a legal absolute name"
        );
        assert!(parse("::1\n", Some(&Action::Direct)).is_ok());
        assert!(parse("2001:db8::/32\n", Some(&Action::Direct)).is_ok());
    }
}
