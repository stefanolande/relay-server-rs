//! Registered listeners, keyed by (address, identifier) like the Scala `isTheSameAs`.

use std::collections::HashMap;
use std::fmt::Write;
use std::net::SocketAddr;
use std::time::Duration;

pub struct Registry {
    clients: HashMap<(SocketAddr, u128), Duration>,
    ttl: Duration,
    max_clients: usize,
}

/// Outcome of [`Registry::register`].
#[derive(Debug, PartialEq, Eq)]
pub enum Registration {
    New,
    Refreshed,
    /// The registry already holds `max_clients` listeners; the ping was ignored.
    Full,
}

impl Registry {
    pub fn new(ttl: Duration, max_clients: usize) -> Self {
        Self {
            clients: HashMap::new(),
            ttl,
            max_clients,
        }
    }

    /// Registers or refreshes a client. Known clients are always refreshed;
    /// new ones are refused once `max_clients` are registered, which bounds outgoing bandwidth.
    pub fn register(&mut self, addr: SocketAddr, identifier: u128, now: Duration) -> Registration {
        if let Some(seen) = self.clients.get_mut(&(addr, identifier)) {
            *seen = now;
            return Registration::Refreshed;
        }
        if self.clients.len() >= self.max_clients {
            return Registration::Full;
        }
        self.clients.insert((addr, identifier), now);
        Registration::New
    }

    /// Drops clients not seen for `ttl`, calling `on_expire` for each.
    pub fn expire(&mut self, now: Duration, mut on_expire: impl FnMut(SocketAddr)) {
        let ttl = self.ttl;
        self.clients.retain(|(addr, _), last_seen| {
            let alive = *last_seen + ttl > now;
            if !alive {
                on_expire(*addr);
            }
            alive
        });
    }

    /// Fills `out` with the current destinations (reuses the caller's allocation).
    pub fn destinations(&self, out: &mut Vec<SocketAddr>) {
        out.clear();
        out.extend(self.clients.keys().map(|(addr, _)| *addr));
    }

    pub fn len(&self) -> usize {
        self.clients.len()
    }

    /// `{"clients":[{"ip":"1.2.3.4","port":5000,"lastSeen":"2026-01-01T00:00:00.000Z"}]}`
    pub fn to_json(&self) -> String {
        let mut entries: Vec<_> = self.clients.iter().collect();
        entries.sort_unstable_by_key(|((addr, _), _)| *addr);
        let mut s = String::with_capacity(16 + entries.len() * 72);
        s.push_str("{\"clients\":[");
        for (i, ((addr, _), seen)) in entries.into_iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(
                s,
                "{{\"ip\":\"{}\",\"port\":{},\"lastSeen\":\"{}\"}}",
                addr.ip(),
                addr.port(),
                crate::time::iso8601(*seen)
            );
        }
        s.push_str("]}");
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn register_refresh_and_expire() {
        let mut r = Registry::new(Duration::from_secs(10), 100);
        let a = addr("10.0.0.1:5000");
        assert_eq!(
            r.register(a, 1, Duration::from_secs(100)),
            Registration::New
        );
        assert_eq!(
            r.register(a, 1, Duration::from_secs(105)),
            Registration::Refreshed,
            "refresh is not a new client"
        );
        assert_eq!(
            r.register(a, 2, Duration::from_secs(105)),
            Registration::New,
            "other identifier on same address"
        );
        assert_eq!(
            r.register(addr("10.0.0.2:5000"), 1, Duration::from_secs(100)),
            Registration::New
        );
        assert_eq!(r.len(), 3);

        let mut expired = vec![];
        r.expire(Duration::from_secs(110), |a| expired.push(a));
        assert_eq!(expired, vec![addr("10.0.0.2:5000")]);
        assert_eq!(r.len(), 2);

        let mut out = vec![];
        r.destinations(&mut out);
        assert_eq!(out, vec![a, a]);

        r.expire(Duration::from_secs(115), |_| {});
        assert_eq!(r.len(), 0);
    }

    #[test]
    fn refuses_new_clients_when_full() {
        let mut r = Registry::new(Duration::from_secs(10), 2);
        let (a, b, c) = (addr("10.0.0.1:1"), addr("10.0.0.2:1"), addr("10.0.0.3:1"));
        assert_eq!(r.register(a, 1, Duration::from_secs(1)), Registration::New);
        assert_eq!(r.register(b, 1, Duration::from_secs(1)), Registration::New);
        assert_eq!(r.register(c, 1, Duration::from_secs(1)), Registration::Full);
        assert_eq!(r.len(), 2);
        assert_eq!(
            r.register(a, 1, Duration::from_secs(2)),
            Registration::Refreshed,
            "existing clients keep refreshing when full"
        );
        r.expire(Duration::from_secs(11), |_| {});
        assert_eq!(r.len(), 1, "b expired, a was refreshed");
        assert_eq!(r.register(c, 1, Duration::from_secs(11)), Registration::New);
    }

    #[test]
    fn json() {
        let mut r = Registry::new(Duration::from_secs(10), 100);
        assert_eq!(r.to_json(), r#"{"clients":[]}"#);
        r.register(addr("10.0.0.2:6000"), 1, Duration::from_millis(1_500));
        r.register(addr("[::1]:7000"), 1, Duration::from_secs(0));
        assert_eq!(
            r.to_json(),
            r#"{"clients":[{"ip":"10.0.0.2","port":6000,"lastSeen":"1970-01-01T00:00:01.500Z"},{"ip":"::1","port":7000,"lastSeen":"1970-01-01T00:00:00.000Z"}]}"#
        );
    }
}
