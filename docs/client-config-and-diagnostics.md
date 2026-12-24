# Client config and diagnostics

## Client configuration export

`DefaultClientConfigService` renders the client side of a tunnel. Access rules (owner only, audited, `no-store`) are in [security-model.md](security-model.md#client-config-downloads).

| Endpoint | Content | File name |
|---|---|---|
| `GET /tunnels/{id}/config.conf` | wg-quick / official WireGuard app config | `wgdir-<hex>.conf` |
| `GET /tunnels/{id}/networkd.netdev` | systemd-networkd `.netdev` | `wgdir-<hex>.netdev` |
| `GET /tunnels/{id}/networkd.network` | systemd-networkd `.network` | `wgdir-<hex>.network` |
| `GET /tunnels/{id}/qr.png` | PNG QR of the wg-quick text | inline image |

`<hex>` is the lower-case hex id. The first line is a comment `# WGDirector tunnel <name> (WGDIR <hex>)`; the name is sanitised (control, separator, private-use and unassigned characters removed) so it cannot break out of the comment line.

### Values and where they come from

| Config item | Source |
|---|---|
| `PrivateKey` | `tunnel.client_private_key`, or the placeholder `<your private key>` when NULL |
| `Address` | `tunnel.client_address` (e.g. `10.20.30.2/24`, or `10.20.30.5/32`) |
| `DNS` | `wgdirector.client.dns` (omitted when empty) |
| `MTU` | `wgdirector.router.mtu` (default 1420) |
| `[Peer] PublicKey` | `tunnel.router_public_key` |
| `PresharedKey` | `tunnel.preshared_key` (omitted when none) |
| `AllowedIPs` | `wgdirector.client.allowed-ips` (default `10.0.0.0/8`) plus the router address as a `/32`, then de-duplicated: invalid entries, duplicates and entries contained in another entry are dropped, first-seen order kept |
| `Endpoint` | `router.endpoint-host` + `:` + the tunnel's listen port (IPv6 hosts are bracketed) |
| `PersistentKeepalive` | `wgdirector.client.persistent-keepalive` (default 25; omitted when 0) |

### wg-quick

Example (from the golden test, `allowed-ips=192.168.0.0/16`, DNS `1.1.1.1, 9.9.9.9`):

```ini
# WGDirector tunnel Laptop (WGDIR 0A1B)
[Interface]
PrivateKey = <key>
Address = 10.20.30.2/24
DNS = 1.1.1.1, 9.9.9.9
MTU = 1420

[Peer]
PublicKey = <router public key>
PresharedKey = <psk>
AllowedIPs = 192.168.0.0/16, 10.20.30.1/32
Endpoint = vpn.example.org:51830
PersistentKeepalive = 25
```

### systemd-networkd

Two files with comments telling where to save them (`/etc/systemd/network/wgdir-<hex>.netdev` / `.network`).

- `.netdev`: `[NetDev] Name=wg-<hex> Kind=wireguard MTUBytes=...`, `[WireGuard] PrivateKey=...`, `[WireGuardPeer]` with `PublicKey`, optional `PresharedKey`, `AllowedIPs` (comma separated), `Endpoint`, optional `PersistentKeepalive`. It carries the private key: the comment advises `chmod 0640` and `chown root:systemd-network` (and mentions `PrivateKeyFile=`).
- `.network`: `[Match] Name=wg-<hex>`, `[Network] Address=...`, `DNS=` per server, and one `[Route] Destination=` per AllowedIP.

### QR code

PNG, 400x400, error correction M, margin 2, UTF-8. It encodes exactly the wg-quick text, for the official WireGuard mobile apps. The details page requests it only after the owner clicks "Show QR code" (shoulder-surfing and audit noise): it opens in a popup, and the image is dropped again when the popup closes. Without JavaScript the link falls back to `?qr=1`, which renders the same popup server-side. Each fetch of `qr.png` is audited.

### Copy to clipboard

Next to each download button sits a clipboard button. It fetches the same file (so it is audited as a download of that format), copies the text, and opens a popup with a green "Configuration copied to clipboard" header and the raw text in a read-only box with its own copy button. Browsers only allow clipboard writes in a secure context (HTTPS or localhost); elsewhere the popup says "Copy the configuration below" and selects the text instead. The text is cleared from the page when the popup closes.

### Own public key (placeholder)

If the user supplied their own public key at creation, WGDirector never held a client private key. Then wg-quick and `.netdev` contain `PrivateKey = <your private key>` (wg-quick also gets the comment `# This tunnel was created with your own public key; insert your private key below.`), and the QR code encodes that placeholder, so the user must edit the config before use.

## Diagnostics

`POST /tunnels/{id}/diagnostics` (owner or admin, CSRF) calls `RouterDiagnosticsService.run(tunnel)` and re-renders the details page with the result.

| Result field | Source |
|---|---|
| Peer present | `print /interface/wireguard/peers ?comment=WGDIR <hex>` returns an entry |
| Last handshake | peer `last-handshake` (raw RouterOS value such as `1m23s`; none = never) |
| rx / tx bytes | peer `rx`, `tx` |
| Current endpoint | `current-endpoint-address` + `current-endpoint-port` (`null` when the port is `0`) |
| Ping | `/ping address=<client address host> count=3` executed on the router with a **5 s** timeout; the last reply carrying `sent`/`received` is the summary, `avg-rtt` (or last `time`) as RTT |

Behaviour:

- A disabled tunnel returns "Tunnel is disabled" without contacting the router.
- Router unreadable -> "Router unreachable"; no peer -> "WireGuard peer not found on the router". A ping timeout or ping error is reported as no replies (0 of 3) while peer data stays valid.
- The ping needs the `test` policy on the router user.
- The ping goes to the client address (`/32` host for single-IP tunnels, the second host for subnets), not to the remote network.
- Non-admin users see a generic message on failure; admins see the detail.

### Rate limiting and load protection

| Limit | Value |
|---|---|
| Per-tunnel minimum interval | 10 s: a repeat request inside the window returns the cached result |
| Cache | per hex id, evicted after 10 min |
| Concurrency | global semaphore, 2 concurrent runs; a request waits up to 6 s for a permit, then returns "Diagnostics are busy, try again in a moment" |
| Router connection | shared single connection, so a ping (<= 5 s) also delays other router calls |

The rate limiting is in memory per instance and resets on restart.
