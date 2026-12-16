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
| `AUDIO_BIND` | *(same as `UDP_BIND`)* | bind address of the audio input socket only, e.g. `127.0.0.1` or a Tailscale IP, so `AUDIO_PORT` is not reachable from the internet |
| `MAX_CLIENTS` | `100` | listeners beyond this are refused (existing ones keep refreshing), which caps outgoing bandwidth at about 27 kbit/s each |
| `UDP_PACKET_SIZE` | `8192` | larger datagrams are dropped, not truncated |
| `CLIENT_TTL` | `10` | seconds a listener stays registered after its last ping |
| `CLIENT_EXPIRATION_CHECK` | `1` | seconds between expiry sweeps |
| `PING_MAX_SKEW` | `15` | max \|server time − ping time\| in seconds |
| `SSE_INTERVAL` | `1` | seconds between updates on `/api/clients` |
| `LOG_LEVEL` | `info` | `error`, `warn`, `info`, `debug` |

## HTTP endpoints

All on `WEB_URL:WEB_PORT` (keep it on localhost: the counters show listener and source addresses).

| Path | What |
|---|---|
| `GET /` | status page with the registered listeners |
| `GET /api/clients` | the same list as Server-Sent Events, every `SSE_INTERVAL` |
| `GET /api/status` | JSON: uptime, listeners, the last audio datagram and how long ago, the current scan label and when it changed, packet counters, per-source detail |
| `GET /metrics` | the same counters in Prometheus text format |

Datagrams on `AUDIO_PORT` that start with `FF 00 01` are counted as scan labels (`FF 00 01 <UTF-8 label>`, sent by
radioware-source), everything else as audio. Both are forwarded unchanged. The source only sends audio while the
squelch is open, so a stale `lastAudio` with a fresh `lastLabel` means the source is alive but nothing is being
received; both stale means nothing reaches the relay. Counters reset when the relay restarts, and the label's
`changed` time is when this relay first saw it.

```sh
curl -s localhost:8080/api/status
curl -s localhost:8080/metrics | grep -v '^#'
```

Main metrics: `relay_source_last_packet_timestamp_seconds{source,kind}` (`time() - …` gives the age),
`relay_source_packets_total{source,kind}`, `relay_packets_forwarded_total`, `relay_packets_dropped_total{reason}`,
`relay_clients`, `relay_label_info{label}`, `relay_label_last_change_timestamp_seconds`, `relay_uptime_seconds`.
Up to 8 source addresses are tracked (least recently seen replaced).

## Ping format

Listeners send `secret|uuid|epochSeconds` every second. The AES master key is
PBKDF2-HMAC-SHA256(`ENCRYPTION_KEY`, `ENCRYPTION_SALT`, 65 536 rounds, 256 bit).

`0x02 | 12-byte random nonce | AES-256-GCM ciphertext | 16-byte tag`, AAD `radioware-ping-v2`,
GCM key = HMAC-SHA256(master, `radioware-ping-v2 aes-gcm key`). Tampered pings fail the tag, and a nonce seen
in the last 2 × `PING_MAX_SKEW` seconds is rejected, so a captured ping can't be replayed from another address.

A valid ping that registers or refreshes the sender gets the 3-byte ack `FF 00 02` back from the clients port.
Anything else (invalid, replayed, or refused by `MAX_CLIENTS`) gets no reply. `FF 00` is the reserved
non-Opus prefix for non-audio datagrams: `01` is the channel label, `02` is the ack.

## Build / run

```sh
cargo test
cargo build --release
docker build -t radioware/relay .
```

## Install on Debian (systemd)

Each `vX.Y.Z` tag publishes a static x86_64 Linux binary on the GitHub Releases page.
The archive also contains the systemd unit, an example config and `install.sh`.

```sh
curl -fsSLO https://raw.githubusercontent.com/stefanolande/relay-server-rs/main/deploy/install.sh
sudo bash install.sh                  # latest release; asks for the secrets on first install
```

The script:
- downloads the release and verifies its checksum, then checks that the binary runs on this machine;
- installs `/usr/local/bin/relay-server` and the systemd unit;
- on first install, asks for the secrets and writes `/etc/relay-server.env` (mode 600);
- enables and (re)starts the service, and shows the log if it fails to start.

Rerun it at any time to upgrade; an existing config is never touched. Other options:

```sh
sudo bash install.sh --version 0.8.0            # a specific release
sudo bash install.sh --from-file relay-server-0.8.0-x86_64-unknown-linux-musl.tar.gz
sudo bash install.sh --uninstall                # keeps /etc/relay-server.env
```

Without a terminal (for example from automation), a first install puts the example config in place and does not start the service.
Fill in `/etc/relay-server.env`, then run `sudo systemctl enable --now relay-server`.

Firewall:
- UDP 64123 must be open to everyone, because listeners ping it from anywhere.
- UDP 40000 should be open only to the audio source.
- Keep the web page on `127.0.0.1` unless it's behind authentication, because it lists listener IPs.

To publish a release, bump `version` in `Cargo.toml`, commit, then `git tag vX.Y.Z && git push origin vX.Y.Z`.
The workflow refuses a tag that doesn't match `Cargo.toml`.
