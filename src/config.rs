//! Configuration from environment variables. Names and defaults match the original `application.conf`.

use crate::allowlist::Allowlist;
use crate::log::Level;
use std::time::Duration;

pub struct Config {
    pub web_url: String,
    pub web_port: u16,
    pub udp_bind: String,
    pub audio_bind: String,
    pub max_clients: usize,
    pub accept_legacy_pings: bool,
    pub clients_port: u16,
    pub audio_port: u16,
    pub udp_packet_size: usize,
    pub audio_allowed_sources: Allowlist,
    pub client_ttl: Duration,
    pub client_expiration_check: Duration,
    pub ping_max_skew_secs: i64,
    pub sse_interval: Duration,
    pub log_level: Level,
    pub encryption_key: String,
    pub encryption_salt: String,
    pub ping_secret: String,
}

impl Config {
    pub fn from_env() -> Result<Config, String> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Config, String> {
        let mut errors = Vec::new();

        let mut required = |name: &str| match get(name) {
            Some(v) if !v.is_empty() => v,
            _ => {
                errors.push(format!("{name} is required"));
                String::new()
            }
        };
        let encryption_key = required("ENCRYPTION_KEY");
        let encryption_salt = required("ENCRYPTION_SALT");
        let ping_secret = required("PING_SECRET");

        fn num<T: std::str::FromStr>(
            get: &impl Fn(&str) -> Option<String>,
            errors: &mut Vec<String>,
            name: &str,
            default: T,
        ) -> T {
            match get(name) {
                None => default,
                Some(v) => v.trim().parse().unwrap_or_else(|_| {
                    errors.push(format!("{name}: invalid value {v:?}"));
                    default
                }),
            }
        }
        let secs = |v: u64| Duration::from_secs(v);

        let udp_bind = get("UDP_BIND").unwrap_or_else(|| "0.0.0.0".into());
        let cfg = Config {
            web_url: get("WEB_URL").unwrap_or_else(|| "localhost".into()),
            web_port: num(&get, &mut errors, "WEB_PORT", 8080),
            audio_bind: get("AUDIO_BIND")
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| udp_bind.clone()),
            udp_bind,
            max_clients: num(&get, &mut errors, "MAX_CLIENTS", 100),
            accept_legacy_pings: num(&get, &mut errors, "ACCEPT_LEGACY_PINGS", true),
            clients_port: num(&get, &mut errors, "CLIENTS_PORT", 64123),
            audio_port: num(&get, &mut errors, "AUDIO_PORT", 40000),
            udp_packet_size: num(&get, &mut errors, "UDP_PACKET_SIZE", 8192),
            audio_allowed_sources: Allowlist::parse(
                &get("AUDIO_ALLOWED_SOURCES").unwrap_or_default(),
            )
            .unwrap_or_else(|e| {
                errors.push(format!("AUDIO_ALLOWED_SOURCES: {e}"));
                Allowlist::default()
            }),
            client_ttl: secs(num(&get, &mut errors, "CLIENT_TTL", 10)),
            client_expiration_check: secs(num(&get, &mut errors, "CLIENT_EXPIRATION_CHECK", 1)),
            ping_max_skew_secs: num(&get, &mut errors, "PING_MAX_SKEW", 15),
            sse_interval: secs(num(&get, &mut errors, "SSE_INTERVAL", 1)),
            log_level: match get("LOG_LEVEL") {
                None => Level::Info,
                Some(v) => Level::parse(&v).unwrap_or_else(|| {
                    errors.push(format!(
                        "LOG_LEVEL: invalid value {v:?} (error|warn|info|debug)"
                    ));
                    Level::Info
                }),
            },
            encryption_key,
            encryption_salt,
            ping_secret,
        };

        if cfg.udp_packet_size == 0 || cfg.udp_packet_size > 65_535 {
            errors.push("UDP_PACKET_SIZE must be between 1 and 65535".into());
        }
        if cfg.max_clients == 0 {
            errors.push("MAX_CLIENTS must be > 0".into());
        }
        if cfg.client_expiration_check.is_zero() || cfg.sse_interval.is_zero() {
            errors.push("CLIENT_EXPIRATION_CHECK and SSE_INTERVAL must be > 0".into());
        }
        if errors.is_empty() {
            Ok(cfg)
        } else {
            Err(errors.join("; "))
        }
    }

    /// Loggable summary. Secrets are intentionally left out.
    pub fn summary(&self) -> String {
        format!(
            "web={}:{} udp_bind={} audio_bind={} clients_port={} audio_port={} audio_allowed_sources={} max_clients={} accept_legacy_pings={} \
             udp_packet_size={} client_ttl={}s \
             expiration_check={}s ping_max_skew={}s sse_interval={}s",
            self.web_url,
            self.web_port,
            self.udp_bind,
            self.audio_bind,
            self.clients_port,
            self.audio_port,
            self.audio_allowed_sources,
            self.max_clients,
            self.accept_legacy_pings,
            self.udp_packet_size,
            self.client_ttl.as_secs(),
            self.client_expiration_check.as_secs(),
            self.ping_max_skew_secs,
            self.sse_interval.as_secs()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn load(vars: &[(&str, &str)]) -> Result<Config, String> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::from_lookup(|k| map.get(k).cloned())
    }

    #[test]
    fn defaults_and_required() {
        let err = load(&[]).err().unwrap();
        assert!(
            err.contains("ENCRYPTION_KEY")
                && err.contains("ENCRYPTION_SALT")
                && err.contains("PING_SECRET")
        );

        let c = load(&[
            ("ENCRYPTION_KEY", "KEY-xyz"),
            ("ENCRYPTION_SALT", "SALT-xyz"),
            ("PING_SECRET", "PING-xyz"),
        ])
        .unwrap();
        assert_eq!(
            (c.web_url.as_str(), c.web_port, c.clients_port, c.audio_port),
            ("localhost", 8080, 64123, 40000)
        );
        assert_eq!(c.client_ttl, Duration::from_secs(10));
        assert_eq!(
            (c.udp_bind.as_str(), c.audio_bind.as_str()),
            ("0.0.0.0", "0.0.0.0")
        );
        assert_eq!(c.max_clients, 100);
        assert!(
            c.accept_legacy_pings,
            "legacy pings accepted during the rollout"
        );
        assert!(!c.summary().contains("xyz"), "no secrets in summary");
    }

    #[test]
    fn audio_bind_defaults_to_udp_bind() {
        let secrets = [
            ("ENCRYPTION_KEY", "k"),
            ("ENCRYPTION_SALT", "s"),
            ("PING_SECRET", "p"),
        ];
        let c = load(&[secrets[0], secrets[1], secrets[2], ("UDP_BIND", "::")]).unwrap();
        assert_eq!(c.audio_bind, "::");
        let c = load(&[
            secrets[0],
            secrets[1],
            secrets[2],
            ("AUDIO_BIND", "127.0.0.1"),
        ])
        .unwrap();
        assert_eq!(
            (c.udp_bind.as_str(), c.audio_bind.as_str()),
            ("0.0.0.0", "127.0.0.1")
        );
        let err = load(&[secrets[0], secrets[1], secrets[2], ("MAX_CLIENTS", "0")])
            .err()
            .unwrap();
        assert!(err.contains("MAX_CLIENTS"), "{err}");
    }

    #[test]
    fn invalid_numbers() {
        let err = load(&[
            ("ENCRYPTION_KEY", "k"),
            ("ENCRYPTION_SALT", "s"),
            ("PING_SECRET", "p"),
            ("WEB_PORT", "x"),
        ])
        .err()
        .unwrap();
        assert!(err.contains("WEB_PORT"));

        let err = load(&[
            ("ENCRYPTION_KEY", "k"),
            ("ENCRYPTION_SALT", "s"),
            ("PING_SECRET", "p"),
            ("AUDIO_ALLOWED_SOURCES", "10.0.0.1,nope"),
        ])
        .err()
        .unwrap();
        assert!(
            err.contains("AUDIO_ALLOWED_SOURCES") && err.contains("nope"),
            "{err}"
        );
    }
}
