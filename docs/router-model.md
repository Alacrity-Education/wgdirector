# Router model

How a `Tunnel` row maps to MikroTik RouterOS configuration, how it is provisioned and removed, and how the RouterOS API client behaves.

## Per-tunnel router entries

An enabled tunnel is exactly three entries. A disabled tunnel has none (the DB row keeps addresses, port and keys reserved).

| # | Menu (`RouterPaths`) | Attributes managed (`DesiredEntries`) |
|---|---|---|
| 1 | `/interface/wireguard` | `name` (`<interface-prefix><hex>`, e.g. `wgdir-0A1B`), `listen-port`, `private-key` (router key), `mtu` (`router.mtu`, default 1420), `comment` |
| 2 | `/interface/wireguard/peers` | `interface`, `public-key` (client key), `allowed-address` (= `remote_cidr` only), `preshared-key` (only if the tunnel has one), `comment` |
| 3 | `/ip/address` | `address` (= `router_address`), `network` (only for /32 point-to-point), `interface`, `comment` |

Anything else on an entry (extra attributes set by an admin) is ignored when comparing.

### The `WGDIR XXXX` comment

- Every managed entry carries the comment `"WGDIR " + hexId` (`Tunnel.routerComment()`), where `hexId` is 4-6 upper-case hex digits (random, from `SecureRandom`; starts at 4 digits, tries 20 candidates per length, grows to 6).
- The comment is the identity. Provisioning, deprovisioning, rollback, diagnostics and the nightly scrub all locate entries by it (`print` with query `?comment=WGDIR 0A1B`), never by recorded `.id`.
- Pattern (`RouterPaths.COMMENT_PATTERN`): `^WGDIR(?: ([0-9A-F]{4,6}))?$`. A bare `WGDIR` (no id) matches the pattern but has no hex group: it is treated as not managed by the address conflict check and as "cannot be attributed" (left alone) by the scrub. Comments that start with `WGDIR` but do not match are reported and left alone.
- Interface name, listen port and hex id are unique in the DB.

## `DesiredEntries`

`DesiredEntries.of(tunnel, mtu)` is the single source of truth. Both provisioning (create/update) and the scrub (compare) use it, so what is created is by construction what is later verified.

## Provisioning order and rollback

`MikrotikRouterProvisioner.provision(tunnel)`:

1. `ensure` interface, then peer, then ip address (the order matters: the peer and address reference the interface by name).
2. `ensure(path, comment, desired)`:
   - `print` by comment; none found -> `add`.
   - found -> keep the first, `remove` any duplicates (logged at WARN), then `set` only the attributes that differ. A secret attribute (`private-key`, `preshared-key`) that the router does not echo back is never treated as a difference. Secrets are compared as far as the router shows them. Without the `sensitive` policy (the recommended setup) RouterOS prints them as `*****`: a masked `private-key` is verified through the interface's `public-key`, which the router derives from it; a masked `preshared-key` cannot be verified and is skipped. With `sensitive`, both are compared in clear. (`SecretAttributes`, shared with the scrub.)
3. On any `RouterException`: roll back **by comment** (remove everything carrying the comment from all three menus, ip address first), log incomplete rollbacks, and throw `RouterOperationException`. Rollback is by comment rather than by recorded ids because an `add` that timed out may still have succeeded on the router.

Callers (`DefaultTunnelService`):

| Operation | On router failure |
|---|---|
| create with `enabled=true` | Tunnel row is kept, `enabled=false`, `last_error` set, user sees a generic error |
| enable / approve | Stays disabled, `last_error` set. For approve the approval is persisted first and stands |
| disable | Stays enabled (nothing changed), `last_error` set |
| delete | Always runs the comment-based removal first, even for disabled tunnels (stray entries must not outlive the row; the port gets reused). On failure the row is kept, marked disabled and `router_cleanup_pending=true` (the row is the only record of what is left on the router); retried by the membership job and the scrub |
| `disableBySystem` (membership job) | Always ends disabled; `router_cleanup_pending=true`, `last_error` set |

## Deprovisioning order

`deprovision` removes by comment in the reverse order: `/ip/address`, then peers, then the interface. It attempts all three menus even if one fails, collects the errors and throws only afterwards. Missing entries are fine, so the operation is safe to repeat.

## Listen-port allocation

`ListenPortAllocator` picks the lowest port in `listen-port-min..max` that is unused by any tunnel row **and** by any `/interface/wireguard` entry on the router (managed or not). It fails closed ("Cannot reach the router to allocate a listen port") if the router cannot be read. It runs inside the create lock.

## Idempotency

- `provision` on an already-provisioned tunnel reuses entries and repairs drift (covered by `reprovisionIsIdempotentAndFixesDrift`).
- `deprovision` on a clean router is a no-op.
- Cleanup retries (`retryPendingCleanups`) and every `delete` simply run `deprovision` (safe to repeat).

## Addressing

`AddressPolicyService.plan()` turns the validated remote network into three values (`AddressPlan`); they are stored once and never change.

| Request | `router_address` (router `/ip/address`) | `router_network` | `client_address` (client `Address=`) |
|---|---|---|---|
| Single IP, e.g. `10.20.30.5` (/32) | `<ptp-router-address>/32`, default `10.255.255.1/32` | the remote IP (`10.20.30.5`) | `10.20.30.5/32` |
| `/31`, e.g. `10.20.30.4/31` | `10.20.30.4/31` (first address of the pair) | none | `10.20.30.5/31` |
| Subnet (<= /30), e.g. `10.20.30.0/24` | first host `10.20.30.1/24` | none | second host `10.20.30.2/24` |

- The router always takes the **first** usable host, the client the **second**.
- /32 tunnels are point-to-point: RouterOS `address=10.255.255.1/32 network=10.20.30.5`. All /32 tunnels share the same router-side address; the `network` differs. A request that contains the ptp address is rejected.
- The peer's `allowed-address` is the remote CIDR, which contains the client address.
- Client `AllowedIPs` additionally get the router address as `/32` so the client can reach the router end (see [client-config-and-diagnostics.md](client-config-and-diagnostics.md)).

Policy rules (available/whitelist/blacklist, minimum prefix) are in [addressing-policy.md](addressing-policy.md).

## Router-conflict checks

When `addressing.check-router=true` (default) every create runs `AddressPolicyService.checkRouter` against the live router, after all static checks:

- `print /ip/address`: for every entry that is **not** managed (comment not `WGDIR <hex>`), the address's network must not overlap the request. For a /32 point-to-point entry both the local address and its `network` (remote end) are compared as /32s.
- `print /ip/route`: a route is a conflict when its `dst-address` is not the default route, is equal to or more specific than the request, lies inside the request, and neither `gateway` nor `immediate-gw` starts with the WGDIR interface prefix. Broader routes (e.g. a /16 for a /24 request) and routes via WGDIR interfaces are ignored.
- The error text is generic ("conflicts with a network already used on the router") and does not reveal router details.
- **Fails closed**: if the router cannot be read, the request is rejected ("Cannot verify the address against the router right now, try again later").
- Only creation is checked. Existing tunnels are never re-validated against later router changes.

Also checked, router-independent: existing tunnels' `remote_cidr` overlap (excluding self), reserved ranges (`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/3`), containing the ptp address.

## RouterOS API client (`RouterOsApiClient`)

| Aspect | Behaviour |
|---|---|
| Protocol | RouterOS binary API. Words are UTF-8 with a 1-5 byte variable length prefix; an empty word ends a sentence (`ApiWireCodec`). Login with `/login =name= =password=` (plain login, RouterOS 6.43+). |
| Ports | 8729 API-SSL (default, `tls=true`) or 8728 plain |
| Connection | One lazily opened persistent connection behind a lock: all router calls are serialized (a ping blocks other router traffic for up to its timeout). Closed on error and on shutdown |
| Tagging | Every command carries `.tag=<n>`; replies with another tag are ignored |
| Reply types | `!re` collected, `!done` ends (`=ret=` captured for `add`), `!trap` remembered and thrown as `RouterException` after `!done` (so the connection stays in sync; the category is appended), `!fatal` closes the connection and throws, `!empty` ignored |
| TLS | JDK TLS. With `tls-verify=true` the trust store is the JVM default, or only the PEM in `tls-trust-certificate` when set (it replaces the default store, it is not additive) and the hostname is verified (`HTTPS` endpoint identification) against `router.host` |
| Insecure guard | The constructor throws (app does not start) if `tls=false` or `tls-verify=false` unless `allow-insecure=true`; with it, a WARN is logged. `tls-verify=false` installs a trust-all manager and warns once |
| Timeouts | `connect-timeout` (10s) for the TCP connect; `read-timeout` (30s) for every command; `execute` takes its own timeout (ping: 5s). The timeout is an overall deadline across streamed replies, not just per read. On timeout the connection is dropped (this cancels the command on the router) and a `RouterException` is thrown |
| Retries | Only `print` is retried, once, after a non-timeout I/O error (reconnect). `add`, `set`, `remove`, `execute` are never auto-retried (not idempotent / may have taken effect) |
| Reply caps | A word > 1 MiB, > 1000 words in a sentence, or > 32 MiB for one command's reply drops the connection and throws |
| Credentials | `RouterCredentialsProvider`: configured `username`/`password` win, else `username-command`/`password-command` via `SecretCommand` (run with `command-timeout`, default 30s, output max 64 KiB, cached `credentials-cache-ttl`, default 10m). A failed login invalidates the cache |
| Input checks | Command/path must start with `/` and contain no spaces or `=`; attribute names may not contain `=` or control characters |
| Logging | At DEBUG, sentences are logged with `=password=`, `=private-key=`, `=preshared-key=`, `=secret=` values replaced by `***` |

`wgdirector.router.command-timeout` applies to credential commands, not to router commands.

### RouterOS quirks handled (observed on 7.25.3, see `dev/chr/README.md`)

- An empty `print` returns `!empty` then `!done`, not just `!done`.
- `add` answers `!done =ret=*N`; that is the new `.id`.
- Errors are `!trap =message=...` followed by `!done` (e.g. `failure: already have interface with name ...`, `no such item (4)`).
- `/interface/wireguard/add` accepts `=private-key=` (validated), otherwise generates one.
- Peer `last-handshake` and `persistent-keepalive` are only present when set / after a handshake; `current-endpoint-port` is `0` when unknown.
- Secrets (`private-key`, `preshared-key`) print as `*****` for a user without the `sensitive` policy (verified on 7.25.3); `public-key` is always readable.
