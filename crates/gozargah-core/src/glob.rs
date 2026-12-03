//! Tiny glob matcher: `*` any run, `?` any single char. Case-sensitive, no path semantics.

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::glob_match as g;

    #[test]
    fn literal_and_wildcards() {
        assert!(g("/usr/bin/curl", "/usr/bin/curl"));
        assert!(!g("/usr/bin/curl", "/usr/bin/curl2"));
        assert!(g("*/curl", "/usr/bin/curl"));
        assert!(g("/usr/*/fire*", "/usr/lib/firefox"));
        assert!(g("a?c", "abc"));
        assert!(!g("a?c", "ac"));
        assert!(g("*", ""));
        assert!(g("**x", "abx"));
    }

    #[test]
    fn backtracking() {
        assert!(g("*a*b", "xaxab"));
        assert!(!g("*a*b", "xaxac"));
        assert!(g("*/firefox*", "/snap/firefox/123/usr/lib/firefox/firefox"));
    }

    #[test]
    fn unicode_is_per_char() {
        assert!(g("?", "ی"));
        assert!(g("*گذرگاه*", "برنامه گذرگاه"));
    }
}
