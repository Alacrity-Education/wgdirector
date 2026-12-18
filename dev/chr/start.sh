#!/usr/bin/env bash
# Start the MikroTik CHR dev router in a headless QEMU VM (idempotent).
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
VER="${CHR_VERSION:-7.25.3}"
IMG="$DIR/image/chr-$VER.img"          # pristine image (never modified)
RUN="$DIR/run"
DISK="$RUN/disk-$VER.img"              # working copy used by the VM
PIDFILE="$RUN/qemu.pid"
mkdir -p "$RUN"

if [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "CHR already running (pid $(cat "$PIDFILE"))"; exit 0
fi

if [[ ! -f "$IMG" ]]; then
  mkdir -p "$DIR/image"
  echo "Downloading CHR $VER ..."
  curl -fSLo "$DIR/image/chr-$VER.img.zip" "https://download.mikrotik.com/routeros/$VER/chr-$VER.img.zip"
  unzip -o -d "$DIR/image" "$DIR/image/chr-$VER.img.zip"
fi
[[ -f "$DISK" ]] || cp --sparse=always "$IMG" "$DISK"

qemu-system-x86_64 \
  -name wgdirector-chr \
  -machine q35,accel=kvm -cpu host -smp 1 -m 512 \
  -drive file="$DISK",format=raw,if=virtio \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:18728-:8728,hostfwd=tcp:127.0.0.1:18729-:8729,hostfwd=tcp:127.0.0.1:12222-:22,hostfwd=tcp:127.0.0.1:18080-:80 \
  -device virtio-net-pci,netdev=n0 \
  -display none \
  -serial unix:"$RUN/serial.sock",server,nowait \
  -monitor unix:"$RUN/monitor.sock",server,nowait \
  -pidfile "$PIDFILE" -daemonize

echo "CHR started (pid $(cat "$PIDFILE")). Serial console: socat -,raw,echo=0 UNIX-CONNECT:$RUN/serial.sock"
