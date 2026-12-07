//! Rejects v2 pings whose nonce was already seen, so a captured ping cannot be replayed
//! (for example from another address) while its timestamp is still inside `PING_MAX_SKEW`.

use std::collections::HashMap;

/// Upper bound on remembered nonces. At 1 ping/s per listener and a 30 s memory this is far
/// above any real load; past it, new pings are refused rather than growing memory.
const MAX_ENTRIES: usize = 65_536;

pub struct ReplayCache {
    seen: HashMap<[u8; 12], i64>,
    /// A ping is valid for `max_skew` either side of its timestamp, so a nonce has to be
    /// remembered for `2 * max_skew` after it was first accepted.
    memory_secs: i64,
}

impl ReplayCache {
    pub fn new(max_skew_secs: i64) -> Self {
        Self {
            seen: HashMap::new(),
            memory_secs: max_skew_secs.saturating_mul(2),
        }
    }

    /// Records `nonce` and returns `true` if it is fresh, `false` if it is a replay (or the
    /// cache is full of unexpired nonces).
    pub fn check_and_insert(&mut self, nonce: [u8; 12], now_secs: i64) -> bool {
        if let Some(&expires) = self.seen.get(&nonce) {
            if expires > now_secs {
                return false;
            }
        }
        if self.seen.len() >= MAX_ENTRIES {
            self.seen.retain(|_, &mut expires| expires > now_secs);
            if self.seen.len() >= MAX_ENTRIES {
                return false;
            }
        }
        self.seen
            .insert(nonce, now_secs.saturating_add(self.memory_secs));
        true
    }

    /// Drops expired nonces. Called from the periodic expiry sweep.
    pub fn prune(&mut self, now_secs: i64) {
        self.seen.retain(|_, &mut expires| expires > now_secs);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_replays_until_expiry() {
        let mut c = ReplayCache::new(15);
        let n = [7u8; 12];
        assert!(c.check_and_insert(n, 1000));
        assert!(!c.check_and_insert(n, 1000), "same nonce again");
        assert!(!c.check_and_insert(n, 1029), "still inside 2 x skew");
        assert!(c.check_and_insert([8u8; 12], 1001), "other nonce");
        c.prune(1029);
        assert_eq!(c.len(), 2);
        c.prune(1030);
        assert_eq!(c.len(), 1, "first nonce expired at 1030");
        assert!(c.check_and_insert(n, 1030), "an expired nonce is forgotten");
    }
}
