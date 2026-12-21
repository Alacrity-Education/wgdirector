# MikroTik CHR dev router (QEMU)

A tiny RouterOS v7 CHR VM (1 vCPU, 512 MB, KVM, headless) for developing/testing WGDirector against the RouterOS API.

| What | Value |
|---|---|
| RouterOS | 7.25.3 (stable), free CHR license (1 Mbit/s per-interface limit, irrelevant for API tests) |
| API | `127.0.0.1:18728` -> 8728 |
| API-SSL | `127.0.0.1:18729` -> 8729 (no certificate configured) |
| SSH | `127.0.0.1:12222` -> 22 (`ssh -p 12222 admin@127.0.0.1`) |
| WebFig | http://127.0.0.1:18080 |
| App user | `wgdirector` / `wgdirector-dev` (group `wgdirector`: `read,write,api,test`, no `sensitive`, as in production) |
| Admin | `admin` / `wgdirector-dev` |

All forwards bind to 127.0.0.1 only (QEMU user-mode networking; the router's ether1 is 10.0.2.15/24 via DHCP).

## Usage

```sh
./start.sh        # start in background (idempotent); downloads the image on first run
./provision.sh    # set passwords, enable api, create wgdirector user (idempotent; waits for boot)
python3 -I api_check.py   # smoke test: login, resource/wireguard/address print, wg add/peer/remove, ping
./stop.sh         # ACPI shutdown (falls back to kill)
./stop.sh --reset # stop and delete the working disk -> next start is a factory-fresh router
```

Serial console: `socat -,raw,echo=0 UNIX-CONNECT:run/serial.sock` (keystrokes incl. Ctrl-C go to the router; end the session with `/quit` then Ctrl-\ or kill socat).
QEMU monitor: `socat - UNIX-CONNECT:run/monitor.sock`.

## Files

- `image/` – downloaded pristine `chr-<ver>.img` (+ zip). Never modified. Git-ignored.
- `run/` – working disk copy `disk-<ver>.img`, pidfile, sockets. Git-ignored.
- Override version with `CHR_VERSION=7.x.y ./start.sh` (latest stable: https://upgrade.mikrotik.com/routeros/NEWESTa7.stable).

## API notes observed on 7.25.3

- Empty print result returns `!empty` then `!done` (not just `!done`) – clients must tolerate it.
- `add` returns `!done =ret=*N` (the new `.id`).
- Errors: `!trap =message=...` followed by `!done` (e.g. `failure: already have interface with name wgA`, `no such item (4)`).
- `/interface/wireguard/add` accepts `=private-key=` (validated; `failure: invalid private key`), otherwise generates one.
- Peer `last-handshake` (and `persistent-keepalive`) are only present when set/after a handshake.
