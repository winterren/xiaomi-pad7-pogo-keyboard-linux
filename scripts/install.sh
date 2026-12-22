#!/usr/bin/env bash
# Install the built provider, the versioned devauth image extracted from the
# tablet's own stock modem partition, and udev/systemd activation. Run as root.
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BINARY:-"$ROOT/build/uke-pogo-auth"}
MODEM=${MODEM:-/dev/disk/by-partlabel/modem_a}
DEV=/sys/bus/i2c/devices/5-004c
DRV=/sys/bus/i2c/drivers/hid-nanosic-uke
RELEASE=$(uname -r)

if [ "$(id -u)" != 0 ]; then
    echo "install.sh must be run as root (sudo bash scripts/install.sh)" >&2
    exit 1
fi
if [ ! -x "$BIN" ]; then
    echo "provider binary not found: $BIN" >&2
    echo "run scripts/build.sh first" >&2
    exit 1
fi

echo "== board identity check"
python3 - <<'PY'
data = open("/sys/firmware/devicetree/base/compatible", "rb").read().split(b"\0")
assert b"xiaomi,uke" in data and b"qcom,sm7675" in data, data
print("board compatible ok")
PY
[ $? = 0 ] || exit 1

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "== extracting devauth TA image from $MODEM"
if ! python3 "$ROOT/scripts/pogo_auth_image.py" extract "$MODEM" "$TMP/devauth.mbn"; then
    echo "extract failed; listing IMAGE entries:"
    python3 "$ROOT/scripts/pogo_auth_image.py" list "$MODEM" || true
    exit 1
fi

echo "== installing firmware and provider"
FW="/usr/lib/firmware/$RELEASE/qcom/uke/pogo-auth"
install -d -o root -g root -m 0755 /usr/lib/firmware "$FW"
install -o root -g root -m 0644 "$TMP/devauth.mbn" "$FW/devauth.mbn"
install -o root -g root -m 0755 "$BIN" /usr/libexec/uke-pogo-auth
restorecon /usr/libexec/uke-pogo-auth >/dev/null 2>&1 || true

echo "== installing systemd and udev activation"
install -o root -g root -m 0644 "$ROOT/packaging/uke-pogo-auth.service" /etc/systemd/system/uke-pogo-auth.service
install -o root -g root -m 0644 "$ROOT/packaging/70-uke-pogo.rules" /etc/udev/rules.d/70-uke-pogo.rules
restorecon /etc/systemd/system/uke-pogo-auth.service /etc/udev/rules.d/70-uke-pogo.rules >/dev/null 2>&1 || true
systemctl daemon-reload
udevadm control --reload

echo "== verify image with provider --check"
/usr/libexec/uke-pogo-auth --check "$RELEASE" || exit 1

echo "== rebinding driver to trigger a fresh MCU authentication handshake"
delivered=0
for attempt in 1 2 3; do
    echo "== attempt $attempt"
    systemctl stop uke-pogo-auth.service 2>/dev/null || true
    pkill -x uke-pogo-auth 2>/dev/null || true
    sleep 0.3

    if [ -e "$DRV/5-004c" ]; then
        echo 5-004c > "$DRV/unbind" 2>/dev/null || true
        for i in $(seq 1 50); do
            [ -e "$DRV/5-004c" ] || break
            sleep 0.05
        done
    fi
    if ! echo 5-004c > "$DRV/bind"; then
        echo "driver bind failed"
        continue
    fi

    udevadm trigger --action=add /sys/class/leds/uke-pogo::micmute 2>/dev/null || true
    for i in $(seq 1 20); do
        systemctl is-active --quiet uke-pogo-auth.service && break
        sleep 0.15
    done
    if ! systemctl is-active --quiet uke-pogo-auth.service; then
        systemctl start uke-pogo-auth.service 2>/dev/null || true
    fi

    for i in $(seq 1 80); do
        sleep 0.25
        if grep -q '^auth_token_delivered=1$' "$DEV/bridge_health" 2>/dev/null; then
            delivered=1
            break
        fi
        if ! systemctl is-active --quiet uke-pogo-auth.service; then
            echo "provider service is not active"
            break
        fi
    done
    echo "-- service: $(systemctl is-active uke-pogo-auth.service || true)"
    echo "-- bridge_health:"
    cat "$DEV/bridge_health" 2>/dev/null || true
    echo "-- journal (last 20):"
    journalctl -u uke-pogo-auth.service --no-pager -n 20 || true
    if [ "$delivered" = 1 ]; then
        break
    fi
    echo "not delivered on attempt $attempt"
done

if [ "$delivered" != 1 ]; then
    echo "== FAILED to deliver authentication token" >&2
    exit 2
fi
echo "== SUCCESS: auth_token_delivered=1"
