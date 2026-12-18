#!/usr/bin/env python3
"""Minimal RouterOS API (port 8728) client + smoke test for the CHR dev router.

Usage: python3 -I api_check.py [--host 127.0.0.1] [--port 18728] [--user wgdirector] [--password wgdirector-dev]
"""
import argparse, socket


class RouterOSApi:
    def __init__(self, host, port, timeout=10):
        self.sock = socket.create_connection((host, port), timeout=timeout)

    # --- length encoding -------------------------------------------------
    @staticmethod
    def _enc_len(n):
        if n < 0x80: return bytes([n])
        if n < 0x4000: return (n | 0x8000).to_bytes(2, "big")
        if n < 0x200000: return (n | 0xC00000).to_bytes(3, "big")
        if n < 0x10000000: return (n | 0xE0000000).to_bytes(4, "big")
        return b"\xF0" + n.to_bytes(4, "big")

    def _recv(self, n):
        b = b""
        while len(b) < n:
            c = self.sock.recv(n - len(b))
            if not c: raise ConnectionError("connection closed")
            b += c
        return b

    def _read_len(self):
        c = self._recv(1)[0]
        if c < 0x80: return c
        if c < 0xC0: return ((c & 0x3F) << 8) | self._recv(1)[0]
        if c < 0xE0: return ((c & 0x1F) << 16) | int.from_bytes(self._recv(2), "big")
        if c < 0xF0: return ((c & 0x0F) << 24) | int.from_bytes(self._recv(3), "big")
        return int.from_bytes(self._recv(4), "big")

    # --- sentences -------------------------------------------------------
    def write_sentence(self, words):
        data = b"".join(self._enc_len(len(w.encode())) + w.encode() for w in words) + b"\x00"
        self.sock.sendall(data)

    def read_sentence(self):
        words = []
        while True:
            n = self._read_len()
            if n == 0: return words
            words.append(self._recv(n).decode("utf-8", "replace"))

    def talk(self, *words):
        """Send a command; return list of (reply_type, raw_words, attrs) until !done."""
        self.write_sentence(list(words))
        replies = []
        while True:
            s = self.read_sentence()
            attrs = {}
            for w in s[1:]:
                if w.startswith("="):
                    k, _, v = w[1:].partition("=")
                    attrs[k] = v
            replies.append((s[0], s, attrs))
            if s[0] in ("!done", "!fatal"):
                return replies

    def login(self, user, password):
        r = self.talk("/login", f"=name={user}", f"=password={password}")
        if r[-1][0] != "!done" or any(t == "!trap" for t, _, _ in r):
            raise PermissionError(f"login failed: {r}")


def show(title, replies):
    print(f"--- {title}")
    for typ, words, _ in replies:
        print("  ", words)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18728)
    ap.add_argument("--user", default="wgdirector")
    ap.add_argument("--password", default="wgdirector-dev")
    a = ap.parse_args()

    api = RouterOSApi(a.host, a.port)
    api.login(a.user, a.password)
    print(f"logged in as {a.user}")

    show("/system/resource/print", api.talk("/system/resource/print"))
    show("/interface/wireguard/print", api.talk("/interface/wireguard/print"))
    show("/ip/address/print", api.talk("/ip/address/print"))

    # create + remove a wireguard interface
    r = api.talk("/interface/wireguard/add", "=name=wgtest", "=listen-port=51999", "=comment=WGDIR TEST")
    show("/interface/wireguard/add", r)
    wg_id = r[-1][2].get("ret")
    show("/interface/wireguard/print ?name=wgtest", api.talk("/interface/wireguard/print", "?name=wgtest"))

    # peer with dummy public key
    dummy_pub = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="  # 32 zero bytes, base64
    r = api.talk("/interface/wireguard/peers/add", "=interface=wgtest", f"=public-key={dummy_pub}",
                 "=allowed-address=10.99.0.2/32", "=comment=WGDIR TEST PEER")
    show("/interface/wireguard/peers/add", r)
    peer_id = r[-1][2].get("ret")
    show("/interface/wireguard/peers/print ?interface=wgtest",
         api.talk("/interface/wireguard/peers/print", "?interface=wgtest"))

    # ip address on the wg interface
    r = api.talk("/ip/address/add", "=address=10.99.0.1/24", "=interface=wgtest", "=comment=WGDIR TEST")
    show("/ip/address/add", r)
    addr_id = r[-1][2].get("ret")
    show("/ip/address/print ?interface=wgtest", api.talk("/ip/address/print", "?interface=wgtest"))

    show("/ping =address=127.0.0.1 =count=1", api.talk("/ping", "=address=127.0.0.1", "=count=1"))

    # cleanup
    if addr_id: show("/ip/address/remove", api.talk("/ip/address/remove", f"=.id={addr_id}"))
    if peer_id: show("/interface/wireguard/peers/remove", api.talk("/interface/wireguard/peers/remove", f"=.id={peer_id}"))
    if wg_id: show("/interface/wireguard/remove", api.talk("/interface/wireguard/remove", f"=.id={wg_id}"))
    show("/interface/wireguard/print (after cleanup)", api.talk("/interface/wireguard/print"))


if __name__ == "__main__":
    main()
