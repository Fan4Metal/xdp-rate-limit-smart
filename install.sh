#!/usr/bin/env bash
set -euo pipefail

IFACE="${1:-}"
if [[ -z "$IFACE" ]]; then
  echo "Usage: sudo ./install.sh <interface>" >&2
  echo "Example: sudo ./install.sh eth0" >&2
  exit 2
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo ./install.sh $IFACE" >&2
  exit 1
fi

if ! ip link show "$IFACE" >/dev/null 2>&1; then
  echo "Interface not found: $IFACE" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y clang llvm gcc make libbpf-dev libelf-dev zlib1g-dev iproute2 procps python3

mkdir -p /usr/local/lib/xdp-rate-limit /usr/local/sbin /etc/xdp-rate-limit /sys/fs/bpf/xdp-rate-limit
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf

ARCH="$(uname -m)"
TARGET_ARCH="x86"
case "$ARCH" in
  x86_64|amd64) TARGET_ARCH="x86" ;;
  aarch64|arm64) TARGET_ARCH="arm64" ;;
  armv7l|armv8l|arm) TARGET_ARCH="arm" ;;
  ppc64le) TARGET_ARCH="powerpc" ;;
  s390x) TARGET_ARCH="s390" ;;
  *) echo "Unsupported arch for __TARGET_ARCH: $ARCH" >&2; exit 1 ;;
esac

MULTIARCH="$(gcc -print-multiarch 2>/dev/null || true)"
INCLUDE_ARGS=()
if [[ -n "$MULTIARCH" && -d "/usr/include/$MULTIARCH" ]]; then
  INCLUDE_ARGS+=("-I/usr/include/$MULTIARCH")
fi

build=$(mktemp -d)
trap 'rm -f "$build/filter.o" "$build/loader"; rmdir "$build"' EXIT
clang -O2 -g -Wall -target bpf -D__TARGET_ARCH_${TARGET_ARCH} "${INCLUDE_ARGS[@]}" \
  -c src/xdp_rate_limit.bpf.c \
  -o "$build/filter.o"

gcc -O2 -g -Wall src/xdp_loader.c -o "$build/loader" -lbpf -lelf -lz
# Validate before replacing any installed binaries. Never overwrite an
# existing whitelist, limits, custom group or explicit opt-out.
SSH_CONNECTION=${SSH_CONNECTION:-}
python3 -B -m src.install_config "${SSH_CONNECTION%% *}"

files=()
deploy() {
  # An identical file keeps its mtime, see stale().
  cmp -s "$2" "$3" || install -m "$1" "$2" "$3"
  files+=("$3")
}
deploy 0644 "$build/filter.o" /usr/local/lib/xdp-rate-limit/xdp_rate_limit.bpf.o
deploy 0755 "$build/loader" /usr/local/sbin/xdp-rate-loader
deploy 0755 src/xdp_rate_daemon.py /usr/local/sbin/xdp-rate-daemon
ln -sfn xdp-rate-daemon /usr/local/sbin/xdp-bans
deploy 0755 src/xdp-rate-limit-wrapper /usr/local/sbin/xdp-rate-limit-wrapper
deploy 0644 systemd/xdp-rate-limit@.service /etc/systemd/system/xdp-rate-limit@.service

# Whether a running unit started before the newest installed file. All interfaces
# share these files, so "this run replaced something" is not enough: a run for
# another interface, or an interrupted one, may have replaced them earlier.
stale() {
  local pid age newest
  pid=$(systemctl show -p MainPID --value "$1")
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  age=$(ps -o etimes= -p "$pid") || return 1
  newest=$(stat -c %Y "${files[@]}" | sort -n | tail -n 1)
  (( newest > $(date +%s) - age ))
}

unit="xdp-rate-limit@${IFACE}.service"
systemctl daemon-reload
systemctl enable "$unit"
if systemctl is-active --quiet "$unit" && stale "$unit"; then
  echo "Reloading updated filter. Dynamic bans will be cleared."
  systemctl restart "$unit"
else
  systemctl start "$unit"
fi

while read -r other _; do
  if [[ -n "$other" && "$other" != "$unit" ]] && stale "$other"; then
    other=${other#xdp-rate-limit@}
    echo "NOTE: ${other%.service} still runs the previous version. Update it with: sudo bash install.sh ${other%.service}"
  fi
done < <(systemctl list-units --plain --no-legend --state=active 'xdp-rate-limit@*.service')

echo
echo "Installed and started: xdp-rate-limit@${IFACE}.service"
echo "Config: /etc/xdp-rate-limit/config.json"
echo "Bans: sudo xdp-bans, to remove one: sudo xdp-bans remove IP"
echo "Logs: sudo journalctl -u xdp-rate-limit@${IFACE} -f"
echo
echo "IMPORTANT: make sure your admin/SSH IP is in whitelist before lowering limits."
