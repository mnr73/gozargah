//! Short readable ids for rules/proxies/profiles created from the CLI or UI. Pure and tested.

pub fn base36(mut n: u64) -> String {
    const D: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if n == 0 {
        return "0".into();
    }
    let mut v = Vec::new();
    while n > 0 {
        v.push(D[(n % 36) as usize]);
        n /= 36;
    }
    v.reverse();
    String::from_utf8(v).unwrap()
}

/// `prefix` + time in base36, extended with a counter until `taken` says it is free.
pub fn new_id(prefix: &str, now_ms: u64, taken: impl Fn(&str) -> bool) -> String {
    let base = format!("{prefix}{}", base36(now_ms));
    if !taken(&base) {
        return base;
    }
    (2..)
        .map(|i| format!("{base}-{i}"))
        .find(|c| !taken(c))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base36_and_uniqueness() {
        assert_eq!(base36(0), "0");
        assert_eq!(base36(35), "z");
        assert_eq!(base36(36), "10");
        let a = new_id("r", 1000, |_| false);
        assert_eq!(a, "rrs");
        assert_eq!(new_id("r", 1000, |c| c == "rrs"), "rrs-2");
        assert_eq!(new_id("r", 1000, |c| c == "rrs" || c == "rrs-2"), "rrs-3");
    }
}
