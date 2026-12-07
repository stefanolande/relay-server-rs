//! Decrypted ping message: `secret|uuid|epochSeconds`.

#[derive(Debug, PartialEq, Eq)]
pub struct Ping<'a> {
    pub secret: &'a str,
    pub identifier: u128,
    pub timestamp: i64,
}

impl<'a> Ping<'a> {
    pub fn parse(plain: &'a [u8]) -> Option<Ping<'a>> {
        let text = std::str::from_utf8(plain).ok()?;
        let mut parts = text.split('|');
        let secret = parts.next()?;
        let identifier = parse_uuid(parts.next()?)?;
        let timestamp = parts.next()?.trim().parse::<i64>().ok()?;
        Some(Ping {
            secret,
            identifier,
            timestamp,
        })
    }

    /// Valid if the secret matches and the timestamp is within `max_skew_secs` of `now_secs`, in either direction.
    ///
    /// The Scala version computed `timestamp - now < 15`, which accepts any timestamp in the past
    /// (so captured pings could be replayed forever).
    pub fn is_valid(&self, secret: &str, now_secs: i64, max_skew_secs: i64) -> bool {
        constant_time_eq(self.secret.as_bytes(), secret.as_bytes())
            && self.timestamp.saturating_sub(now_secs).saturating_abs() < max_skew_secs
    }
}

/// Parses a canonical 8-4-4-4-12 hex UUID (case-insensitive).
fn parse_uuid(s: &str) -> Option<u128> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() != 36 || b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
        return None;
    }
    let mut v: u128 = 0;
    for (i, &c) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            continue;
        }
        v = (v << 4) | (c as char).to_digit(16)? as u128;
    }
    Some(v)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &[u8] = b"test|51ba91bf-6b44-470f-9639-afb6687e34a5|1650029970";

    #[test]
    fn parses_message() {
        let p = Ping::parse(MSG).unwrap();
        assert_eq!(p.secret, "test");
        assert_eq!(p.identifier, 0x51ba91bf_6b44_470f_9639_afb6687e34a5);
        assert_eq!(p.timestamp, 1_650_029_970);
        assert_eq!(
            Ping::parse(b"test|51BA91BF-6B44-470F-9639-AFB6687E34A5|1650029970")
                .unwrap()
                .identifier,
            p.identifier
        );
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            &b""[..],
            b"test",
            b"test|51ba91bf-6b44-470f-9639-afb6687e34a5",
            b"test|not-a-uuid|1650029970",
            b"test|51ba91bf-6b44-470f-9639-afb6687e34a5|abc",
            b"test|51ba91bf6b44470f9639afb6687e34a5xxxx|1",
            b"\xff|51ba91bf-6b44-470f-9639-afb6687e34a5|1",
        ] {
            assert!(
                Ping::parse(bad).is_none(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn validation_window_is_symmetric() {
        let p = Ping::parse(MSG).unwrap();
        let ts = p.timestamp;
        assert!(p.is_valid("test", ts, 15));
        assert!(p.is_valid("test", ts + 14, 15));
        assert!(p.is_valid("test", ts - 14, 15));
        assert!(
            !p.is_valid("test", ts + 15, 15),
            "stale ping must be rejected (replay)"
        );
        assert!(
            !p.is_valid("test", ts + 100_000, 15),
            "stale ping must be rejected (replay)"
        );
        assert!(
            !p.is_valid("test", ts - 15, 15),
            "ping from the future must be rejected"
        );
        assert!(!p.is_valid("tesT", ts, 15));
        assert!(!p.is_valid("test2", ts, 15));
        assert!(!p.is_valid("", ts, 15));
    }

    #[test]
    fn no_overflow_on_extreme_timestamps() {
        let p = Ping {
            secret: "s",
            identifier: 0,
            timestamp: i64::MIN,
        };
        assert!(!p.is_valid("s", i64::MAX, 15));
    }
}
