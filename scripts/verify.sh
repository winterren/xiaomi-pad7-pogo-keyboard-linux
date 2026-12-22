#!/usr/bin/env bash
# Show the live authentication and input-device state.
set -uo pipefail

DEV=/sys/bus/i2c/devices/5-004c

echo "== service"
systemctl is-active uke-pogo-auth.service 2>&1 || true
systemctl status uke-pogo-auth.service --no-pager -n 0 2>&1 | head -12 || true

echo "== bridge health"
cat "$DEV/bridge_health" 2>&1 || true

echo "== provider journal (last 20)"
journalctl -u uke-pogo-auth.service --no-pager -n 20 2>&1 || true

echo "== pogo input devices"
grep -A4 -E 'Name="Uke Pogo' /proc/bus/input/devices 2>/dev/null || true

echo "== LED state"
for led in kbd_backlight micmute; do
    p="/sys/class/leds/uke-pogo::$led/brightness"
    [ -e "$p" ] && echo "$p=$(cat "$p")"
done

cat <<'EOF'
== manual input test
  sudo evtest /dev/input/eventX   # choose the Uke Pogo Keyboard/Touchpad event node
EOF
