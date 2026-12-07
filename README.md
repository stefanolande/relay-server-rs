# Relay (Rust)

Relay server for the Radioware project. This is a Rust port of the Scala version (0.7.0).
It keeps the same wire protocol and ports, so existing clients work unchanged.

## Configuration (environment variables)

| Variable | Default | Notes |
|---|---|---|
| `ENCRYPTION_KEY` | **required** | PBKDF2 password for the ping AES key |
| `ENCRYPTION_SALT` | **required** | PBKDF2 salt |
| `PING_SECRET` | **required** | shared secret inside the ping |
| `WEB_URL` / `WEB_PORT` | `localhost` / `8080` | HTTP bind (the Docker image sets `WEB_URL=0.0.0.0`) |
| `CLIENTS_PORT` | `64123` | UDP: pings in, audio out |
| `AUDIO_PORT` | `40000` | UDP: audio in |
| `AUDIO_ALLOWED_SOURCES` | *(empty = any)* | comma-separated IPs/CIDRs allowed to send audio, e.g. `203.0.113.7,10.0.0.0/8` |
| `UDP_BIND` | `0.0.0.0` | UDP bind address (use `::` for dual-stack IPv6) |
| `UDP_PACKET_SIZE` | `8192` | larger datagrams are dropped, not truncated |
| `CLIENT_TTL` | `10` | seconds a listener stays registered after its last ping |
| `CLIENT_EXPIRATION_CHECK` | `1` | seconds between expiry sweeps |
| `PING_MAX_SKEW` | `15` | max \|server time − ping time\| in seconds |
| `SSE_INTERVAL` | `1` | seconds between updates on `/api/clients` |
| `LOG_LEVEL` | `info` | `error`, `warn`, `info`, `debug` |

## Build / run

```sh
cargo test
cargo build --release
docker build -t radioware/relay .
```

## Install on Debian (systemd)

Each `vX.Y.Z` tag publishes a static x86_64 Linux binary on the GitHub Releases page.
The archive also contains the systemd unit and an example config.

```sh
V=0.8.0
curl -LO https://github.com/stefanolande/relay-server-rs/releases/download/v$V/relay-server-$V-x86_64-unknown-linux-musl.tar.gz
curl -LO https://github.com/stefanolande/relay-server-rs/releases/download/v$V/relay-server-$V-x86_64-unknown-linux-musl.tar.gz.sha256
sha256sum -c relay-server-$V-x86_64-unknown-linux-musl.tar.gz.sha256
tar xzf relay-server-$V-x86_64-unknown-linux-musl.tar.gz
cd relay-server-$V-x86_64-unknown-linux-musl

sudo install -m 755 relay-server /usr/local/bin/relay-server
sudo install -m 644 relay-server.service /etc/systemd/system/relay-server.service
# first install only: create the config, then edit the secrets
sudo install -m 600 relay-server.env.example /etc/relay-server.env
sudoedit /etc/relay-server.env

sudo systemctl daemon-reload
sudo systemctl enable --now relay-server
journalctl -u relay-server -f
```

To upgrade, install the new binary and run `sudo systemctl restart relay-server`.

Firewall:
- UDP 64123 must be open to everyone, because listeners ping it from anywhere.
- UDP 40000 should be open only to the audio source.
- Keep the web page on `127.0.0.1` unless it's behind authentication, because it lists listener IPs.

To publish a release, bump `version` in `Cargo.toml`, commit, then `git tag vX.Y.Z && git push origin vX.Y.Z`.
The workflow refuses a tag that doesn't match `Cargo.toml`.

## Differences from the Scala version

- **Ping timestamps are checked in both directions.** The old check accepted any past timestamp, which allowed replays.
  A client whose clock is more than `PING_MAX_SKEW` behind is now rejected.
- The AES key is derived once at startup instead of on every packet.
- Secrets are no longer logged.
- New, opt-in: `AUDIO_ALLOWED_SOURCES` restricts who can send audio. If it's unset, everything is relayed as before, and a warning is logged at startup.
  Dropped packets are logged at most once every 10 s, with a count.
- A failure sending to one client, or a bad datagram, is logged and skipped instead of stopping the relay.
  Fatal errors exit with a non-zero code, and SIGTERM shuts down cleanly.
- `/api/clients` keeps the SSE connection open and pushes updates. The JSON `ip` field no longer has the leading `/` that Java added.
  `lastSeen` is ISO-8601 UTC with a `Z` suffix.
- Only `index.html` is served, and it is embedded in the binary. The old server exposed the whole `static/` directory.
- Ping UUIDs must use the canonical `8-4-4-4-12` form. Java's `UUID.fromString` also accepted shortened groups.
