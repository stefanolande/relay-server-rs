#!/usr/bin/env bash
# Install, upgrade or remove relay-server as a systemd service (Debian/Ubuntu, x86_64).
#
#   sudo ./install.sh                         install or upgrade to the latest release
#   sudo ./install.sh --version 0.8.0         install or upgrade to a specific release
#   sudo ./install.sh --from-file FILE.tar.gz install from a downloaded release archive
#   sudo ./install.sh --uninstall             stop and remove (keeps /etc/relay-server.env)
#
# On first install it asks for the secrets (they must match your clients) and writes
# /etc/relay-server.env. Without a terminal it installs an example config instead and
# does not start the service. An existing config is never touched.
set -euo pipefail

REPO="stefanolande/relay-server-rs"
TARGET="x86_64-unknown-linux-musl"
SERVICE="relay-server"
BIN="/usr/local/bin/relay-server"
UNIT="/etc/systemd/system/relay-server.service"
ENV_FILE="/etc/relay-server.env"

die() { echo "error: $*" >&2; exit 1; }
usage() { sed -n '2,11s/^# \{0,1\}//p' "$0"; }

version=""
from_file=""
uninstall=no
while [ $# -gt 0 ]; do
  case "$1" in
    --version) version="${2:?--version needs a value}"; shift 2 ;;
    --from-file) from_file="${2:?--from-file needs a path}"; shift 2 ;;
    --uninstall) uninstall=yes; shift ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo $0)"
command -v systemctl >/dev/null || die "systemd is required"

if [ "$uninstall" = yes ]; then
  systemctl disable --now "$SERVICE" 2>/dev/null || true
  rm -f "$BIN" "$UNIT"
  systemctl daemon-reload
  echo "relay-server removed. Config kept at $ENV_FILE (delete it yourself if no longer needed)."
  exit 0
fi

[ "$(uname -m)" = x86_64 ] || die "only x86_64 builds are published (this machine is $(uname -m))"
for c in tar sha256sum install; do command -v "$c" >/dev/null || die "$c is required"; done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# --- get the release archive -------------------------------------------------
if [ -n "$from_file" ]; then
  [ -f "$from_file" ] || die "$from_file not found"
  archive=$(cd "$(dirname "$from_file")" && pwd)/$(basename "$from_file")
  if [ -f "$archive.sha256" ]; then
    (cd "$(dirname "$archive")" && sha256sum -c "$(basename "$archive").sha256")
  else
    echo "warning: no $archive.sha256 next to the archive, skipping checksum" >&2
  fi
else
  command -v curl >/dev/null || die "curl is required (apt install curl)"
  if [ -z "$version" ]; then
    latest=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") ||
      die "cannot reach GitHub"
    version="${latest##*/tag/}"
    [[ "$version" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+ ]] || die "no published release found at github.com/$REPO/releases"
  fi
  version="${version#v}"
  name="relay-server-$version-$TARGET.tar.gz"
  base="https://github.com/$REPO/releases/download/v$version"
  echo "downloading relay-server $version"
  curl -fsSL -o "$work/$name" "$base/$name" || die "download failed: $base/$name"
  curl -fsSL -o "$work/$name.sha256" "$base/$name.sha256" || die "download failed: $base/$name.sha256"
  (cd "$work" && sha256sum -c "$name.sha256")
  archive="$work/$name"
fi

tar -xzf "$archive" -C "$work"
dir=$(find "$work" -mindepth 1 -maxdepth 1 -type d -name 'relay-server-*' | head -n 1)
if [ -z "$dir" ] || [ ! -f "$dir/relay-server" ] || [ ! -f "$dir/relay-server.service" ]; then
  die "unexpected archive layout"
fi

# The binary must start and reject an empty config (exit code 2) before it replaces anything.
set +e
env -i "$dir/relay-server" >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ] || die "the downloaded binary does not run on this machine (exit code $rc)"

# --- install -------------------------------------------------------------------
previous=""
[ -x "$BIN" ] && previous=installed
install -m 755 "$dir/relay-server" "$BIN.new"
mv -f "$BIN.new" "$BIN"
install -m 644 "$dir/relay-server.service" "$UNIT"
echo "installed $BIN and $UNIT"

# --- config (first install only) -------------------------------------------------
quote() { # systemd EnvironmentFile double-quoted value
  local v=${1//\\/\\\\}
  v=${v//\"/\\\"}
  printf '"%s"' "$v"
}
ask() { # ask VAR "prompt" [default] [secret]
  local value=""
  while :; do
    if [ "${4:-}" = secret ]; then
      read -rsp "$2: " value </dev/tty; echo >/dev/tty
    else
      read -rp "$2${3:+ [$3]}: " value </dev/tty
    fi
    value=${value:-${3:-}}
    if [ -n "$value" ] || [ "${4:-}" != secret ]; then
      break
    fi
    echo "  a value is required" >/dev/tty
  done
  printf -v "$1" '%s' "$value"
}

configured=yes
key="" salt="" ping="" audio_bind="" sources="" web=""
if [ -f "$ENV_FILE" ]; then
  echo "keeping existing config $ENV_FILE"
elif (exec </dev/tty) 2>/dev/null; then
  echo
  echo "First install: creating $ENV_FILE. The secrets must match the ones your clients use."
  ask key "ENCRYPTION_KEY" "" secret
  ask salt "ENCRYPTION_SALT" "" secret
  ask ping "PING_SECRET" "" secret
  # The audio source normally reaches the relay over Tailscale: suggest this machine's tailnet IP.
  ts_ip=$(tailscale ip -4 2>/dev/null | head -n 1 || true)
  if [ -n "$ts_ip" ]; then
    bind_default=$ts_ip sources_default=100.64.0.0/10
    echo "Tailscale detected: audio will be accepted on $ts_ip (tailnet only)."
  else
    bind_default=127.0.0.1 sources_default=127.0.0.1
    echo "Tailscale not detected: audio will be accepted from this machine only."
  fi
  ask audio_bind "Audio input bind address (AUDIO_BIND: this machine's Tailscale IP, or 127.0.0.1 if the source runs here)" "$bind_default"
  ask sources "IPs/CIDRs allowed to send audio (AUDIO_ALLOWED_SOURCES: the source's Tailscale IP, or 100.64.0.0/10 for the whole tailnet)" "$sources_default"
  ask web "Web page bind address (WEB_URL)" "127.0.0.1"
  (
    umask 077
    {
      echo "# relay-server configuration, see the README for all options."
      echo "ENCRYPTION_KEY=$(quote "$key")"
      echo "ENCRYPTION_SALT=$(quote "$salt")"
      echo "PING_SECRET=$(quote "$ping")"
      echo "AUDIO_BIND=$(quote "$audio_bind")"
      echo "AUDIO_ALLOWED_SOURCES=$(quote "$sources")"
      echo "WEB_URL=$(quote "$web")"
      echo "WEB_PORT=8080"
    } >"$ENV_FILE"
  )
  echo "wrote $ENV_FILE"
else
  install -m 600 "$dir/relay-server.env.example" "$ENV_FILE"
  configured=no
fi

systemctl daemon-reload

if [ "$configured" = no ]; then
  echo
  echo "Example config installed at $ENV_FILE. Fill in the secrets, then start the service:"
  echo "  sudoedit $ENV_FILE"
  echo "  sudo systemctl enable --now $SERVICE"
  exit 0
fi

# --- start / restart -------------------------------------------------------------
systemctl enable --quiet "$SERVICE"
systemctl restart "$SERVICE"
sleep 2
if ! systemctl is-active --quiet "$SERVICE"; then
  journalctl -u "$SERVICE" -n 20 --no-pager >&2 || true
  die "$SERVICE did not start; check $ENV_FILE and the log above"
fi

echo
journalctl -u "$SERVICE" -n 3 --no-pager -o cat || true
echo
if [ -n "$previous" ]; then
  echo "relay-server upgraded and restarted."
else
  echo "relay-server is running. Remember the firewall:"
  echo "  - UDP 64123 open to everyone (listener pings): forward it on the router, and"
  echo "    'sudo ufw allow 64123/udp' if ufw is active"
  echo "  - UDP 40000 only on AUDIO_BIND (the Tailscale IP), never forwarded on the router"
  echo "  - TCP 8080 (status page) not public unless it is behind authentication"
fi
echo "Logs: journalctl -u $SERVICE -f"
