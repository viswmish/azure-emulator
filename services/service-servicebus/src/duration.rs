// SPDX-License-Identifier: CC0-1.0

//! ISO 8601 durations (`PT1M`, `P10675199DT2H48M5.4775807S`) as milliseconds.

/// The "infinite" duration Service Bus reports (`TimeSpan.MaxValue`).
pub const MAX: &str = "P10675199DT2H48M5.4775807S";
pub const MAX_MS: i64 = 922_337_203_685_477;

pub fn parse(s: &str) -> Option<i64> {
    let s = s.trim();
    let rest = s.strip_prefix('P').or_else(|| s.strip_prefix('p'))?;
    let mut total = 0f64;
    let mut num = String::new();
    let mut time = false;
    for c in rest.chars() {
        match c {
            '0'..='9' | '.' => num.push(c),
            'T' | 't' => time = true,
            unit => {
                let n: f64 = num.parse().ok()?;
                num.clear();
                total += n * match (unit.to_ascii_uppercase(), time) {
                    ('Y', false) => 365.0 * 86_400_000.0,
                    ('M', false) => 30.0 * 86_400_000.0,
                    ('W', false) => 7.0 * 86_400_000.0,
                    ('D', false) => 86_400_000.0,
                    ('H', true) => 3_600_000.0,
                    ('M', true) => 60_000.0,
                    ('S', true) => 1000.0,
                    _ => return None,
                };
            }
        }
    }
    if !num.is_empty() {
        return None;
    }
    Some((total as i64).min(MAX_MS))
}

pub fn format(ms: i64) -> String {
    if ms >= MAX_MS {
        return MAX.into();
    }
    let mut out = String::from("P");
    let days = ms / 86_400_000;
    let mut rem = ms % 86_400_000;
    if days > 0 {
        out.push_str(&format!("{days}D"));
    }
    if rem > 0 || days == 0 {
        out.push('T');
        let h = rem / 3_600_000;
        rem %= 3_600_000;
        let m = rem / 60_000;
        rem %= 60_000;
        if h > 0 {
            out.push_str(&format!("{h}H"));
        }
        if m > 0 {
            out.push_str(&format!("{m}M"));
        }
        if rem > 0 || (h == 0 && m == 0) {
            if rem % 1000 == 0 {
                out.push_str(&format!("{}S", rem / 1000));
            } else {
                out.push_str(&format!("{}.{:03}S", rem / 1000, rem % 1000));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn roundtrip() {
        assert_eq!(super::parse("PT1M"), Some(60_000));
        assert_eq!(super::parse("P1DT30S"), Some(86_430_000));
        assert_eq!(super::parse(super::MAX), Some(super::MAX_MS));
        assert_eq!(super::format(60_000), "PT1M");
        assert_eq!(super::format(1_500), "PT1.500S");
        assert_eq!(super::format(86_400_000), "P1D");
    }
}
