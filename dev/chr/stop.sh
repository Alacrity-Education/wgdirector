#!/usr/bin/env bash
# Stop the CHR VM. Pass --reset to also delete the working disk (fresh router on next start).
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
PIDFILE="$DIR/run/qemu.pid"
if [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  PID="$(cat "$PIDFILE")"
  # graceful ACPI shutdown first, then hard kill
  if command -v socat >/dev/null; then echo system_powerdown | socat - UNIX-CONNECT:"$DIR/run/monitor.sock" >/dev/null || true; fi
  for _ in $(seq 1 20); do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
  kill "$PID" 2>/dev/null || true
  echo "CHR stopped"
else
  echo "CHR not running"
fi
rm -f "$PIDFILE"
if [[ "${1:-}" == "--reset" ]]; then rm -f "$DIR"/run/disk-*.img; echo "working disk removed"; fi
