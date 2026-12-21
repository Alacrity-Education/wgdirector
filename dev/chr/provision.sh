#!/usr/bin/env bash
# Idempotent first-boot provisioning of the CHR dev router via its serial console.
#  - admin password      -> wgdirector-dev
#  - api service enabled  on 8728
#  - user wgdirector / wgdirector-dev in group wgdirector (read,write,api,test: no "sensitive", as in production)
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
SOCK="$DIR/run/serial.sock"
[[ -S "$SOCK" ]] || { echo "serial socket missing; run start.sh first" >&2; exit 1; }
exec python3 -I - "$SOCK" <<'PY'
import socket, sys, time, re

SOCK = sys.argv[1]
PW = "wgdirector-dev"

s = socket.socket(socket.AF_UNIX); s.connect(SOCK); s.settimeout(0.5)
buf = ""

def read_until(pats, timeout=30):
    global buf
    end = time.time() + timeout
    while time.time() < end:
        try:
            d = s.recv(4096)
            if d: buf += d.decode("utf-8", "replace")
        except socket.timeout:
            pass
        for p in pats:
            m = re.search(p, buf)
            if m:
                out = buf[:m.end()]; buf = buf[m.end():]
                return p, out
    raise TimeoutError(f"waiting for {pats}; tail={buf[-300:]!r}")

def send(t): s.sendall(t.encode())

PROMPT = r"\] > $|\] >\s*$"
# Get to a login prompt (wait for boot if needed; log out any leftover session)
for _ in range(40):
    send("\x03\x03\r")   # Ctrl-C: abandon any half-typed/continued input line
    try:
        p, _ = read_until([r"Login: ?$", PROMPT], timeout=3); break
    except TimeoutError:
        pass
else:
    sys.exit("router not reachable on serial console")
if p != r"Login: ?$":
    send("/quit\r"); read_until([r"Login: ?$"], 15)

def login(user, pw):
    # "+cte300w" = no colors, no terminal auto-detect, dumb terminal, 300 columns: easier to script
    send(user + "+cte300w\r"); read_until([r"Password: ?$"], 10)
    send(pw + "\r")
    return read_until([r"Login failed", r"\[Y/n\]", r"new password> ?$", PROMPT], 20)

p, out = login("admin", "")
if p == r"Login failed":
    read_until([r"Login: ?$"], 15)
    p, out = login("admin", PW)
    if p == r"Login failed": sys.exit("cannot log in as admin with empty or dev password")
if p == r"\[Y/n\]":            # software license prompt
    send("n\r"); p, out = read_until([r"new password> ?$", PROMPT], 15)
if p == r"new password> ?$":   # forced password change on first login
    send(PW + "\r"); read_until([r"repeat new password> ?$"], 10)
    send(PW + "\r"); p, out = read_until([PROMPT], 20)
    time.sleep(1)
    print("admin password set")

def cmd(c):
    """Send a command, collect output until the console has been quiet for 1s at a prompt."""
    global buf
    buf = ""
    send(c + "\r")
    end, last = time.time() + 30, time.time()
    while time.time() < end:
        try:
            d = s.recv(4096)
            if d: buf += d.decode("utf-8", "replace"); last = time.time(); continue
        except socket.timeout:
            pass
        if time.time() - last > 1.0 and re.search(PROMPT, buf): break
    out, buf = buf.replace("\r", ""), ""
    print("> " + c); print("\n".join(l for l in out.splitlines()[1:] if not re.search(PROMPT, l)).strip())
    return out

# Re-apply in case admin was not forced to change password
cmd(f'/user set [find name=admin] password="{PW}"')
cmd('/ip service set api disabled=no port=8728')
cmd('/user group add name=wgdirector policy=read,write,api,test')  # fails harmlessly if it exists
cmd('/user group set [find name=wgdirector] policy=read,write,api,test')
cmd(f'/user add name=wgdirector group=wgdirector password="{PW}" comment="WGDirector dev"')  # fails harmlessly if it exists
cmd(f'/user set [find name=wgdirector] group=wgdirector password="{PW}"')
cmd('/ip service print where name~"api"')
cmd('/user print where name~"admin|wgdirector"')
send("/quit\r")
print("provisioning done")
PY
