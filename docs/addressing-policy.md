# Addressing policy

`AddressPolicyService.validateAndPlan(requested, excludeTunnelId, admin)` decides whether a requested remote network or single IP may be used, and computes the addresses (see [router-model.md](router-model.md#addressing)). It is called with the app-wide create lock held, so checks and insert are atomic within one instance.

IPv4 only. Parsing is strict and manual (`Ipv4Cidr`, never `InetAddress`, so no DNS lookups): no leading zeros, octets 0-255, prefix 0-32; a bare IP means /32. IPv6, hostnames and `010.1.1.1` are rejected.

## Configuration

| Property | Default | Meaning |
|---|---|---|
| `wgdirector.addressing.available` | `[10.0.0.0/8]` | Classes a request must lie inside. At least one entry required |
| `wgdirector.addressing.whitelist` | `[]` | Allow rules (carve-outs inside blacklisted space). Never extends `available` |
| `wgdirector.addressing.blacklist` | `[]` | Deny rules |
| `wgdirector.addressing.ptp-router-address` | `10.255.255.1` | Router-side address for /32 tunnels. Must be a single IPv4 address |
| `wgdirector.addressing.min-user-prefix` | `24` | Smallest prefix (largest network) a non-admin may request, 0-32. Admins exempt |
| `wgdirector.addressing.check-router` | `true` | Also check against the live router config |

List entries are parsed at startup (`@PostConstruct`); a malformed entry, an entry with host bits set (e.g. `10.1.2.3/16`), an empty `available`, a non-/32 ptp address or `min-user-prefix` outside 0-32 fails startup with a message naming the property.

## Check order

1. Parse; reject host bits set (message suggests the network, e.g. `did you mean 10.1.2.0/24?`).
2. Reject anything overlapping a reserved range: `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/3` (multicast, reserved, broadcast).
3. Non-admin: reject prefix shorter than `min-user-prefix`.
4. Classes: available / whitelist / blacklist (below).
5. Reject a request that contains the ptp router address.
6. Reject overlap with any existing tunnel's `remote_cidr` (either contains the other; the message names the other tunnel's hex id only, never its owner).
7. If `check-router`: reject overlap with non-WGDIR router addresses or routes (see [router-model.md](router-model.md#router-conflict-checks)); fails closed when the router is unreadable.

## Available, whitelist, blacklist

- **available**: the request must be contained in at least one entry, otherwise `is not inside any permitted address range`. A network larger than the class is also outside it.
- Inside that, every containing entry of the three lists is a rule with a prefix length. The most specific rule (longest prefix) decides:
  - an `available` entry is an *allow* rule,
  - a `whitelist` entry is an *allow* rule and must be strictly more specific than the current best to win,
  - a `blacklist` entry is a *deny* rule and wins on a tie (`>=`).
- **Contained blacklist**: after the decision, if the request is allowed but contains a blacklisted network more specific than the deciding rule, it is rejected (`contains blacklisted network ...`). This stops a big request from swallowing a blacklisted sub-range.
- A whitelist entry outside `available` has no effect.

## Overlap rules summary

| Compared against | Rule |
|---|---|
| Other tunnels | No overlap at all (equal, contained or containing) |
| Blacklist | Request must not be inside a blacklisted range unless a more specific whitelist/available rule applies, and must not contain a more specific blacklisted range |
| Router addresses and routes | No overlap with foreign addresses; no equal-or-more-specific foreign route inside the request (default route, broader routes and routes via WGDIR interfaces ignored) |
| ptp router address | Request must not contain it |
| Reserved ranges | Never allowed |

## Automatic assignment

With `auto-allocate-pool` set (for example `10.12.31.0/24`, `auto-allocate-prefix=30`), the create form no longer asks users for a network:

- A blank request gets the lowest block of the pool that passes every check above (classes, other tunnels, router conflicts). With /30 blocks the router takes the first host (`10.12.31.1/30`) and the client the second (`10.12.31.2/30`); a deleted tunnel's block is reused.
- Non-admins who send a network anyway are rejected (`Addresses are assigned automatically`). Admins may leave it blank or name any network that passes the normal rules.
- The user minimum prefix does not apply to assigned blocks (the app picks the size).
- If the router cannot be read, allocation fails closed after one attempt instead of trying every block.
- Startup fails if the pool has host bits set, lies outside `available`, or the prefix is not between the pool's own prefix and 32.
- A /24 holds 64 /30 blocks.

## Minimum prefix for non-admins

With the default `/24`, a user can request a `/24` to a `/32` but not a `/16`. Admins can request any size that passes the other rules (`10.1.0.0/16` as admin plans `10.1.0.1/16`).

## Worked examples (from `AddressPolicyServiceTest`)

Setup A (`layeredRules`): `available=[10.0.0.0/8]`, `whitelist=[10.10.5.0/24]`, `blacklist=[10.10.0.0/16]`, min prefix 24.

| Request | Who | Result | Why |
|---|---|---|---|
| `10.10.5.0/25` | admin | allowed | whitelist `/24` is more specific than blacklist `/16` |
| `10.10.6.0/24` | admin | rejected | inside blacklisted `10.10.0.0/16` |
| `10.10.0.0/16` | admin | rejected | equal prefix: deny wins |
| `10.0.0.0/12` | admin | rejected | `contains blacklisted network 10.10.0.0/16` |
| `10.20.0.0/24` | user | allowed | only `available` applies |

Setup B (`blacklistInsideWhitelistInsideBlacklist`): `available=[10.0.0.0/8]`, `whitelist=[10.1.0.0/16]`, `blacklist=[10.0.0.0/12, 10.1.2.0/24]`.

| Request | Result | Why |
|---|---|---|
| `10.1.3.0/24` | allowed | whitelist `/16` beats blacklist `/12` |
| `10.1.2.0/24` | rejected | blacklist `/24` beats whitelist `/16` |
| `10.2.0.0/24` | rejected | blacklist `/12` beats available `/8` |

Setup C (`denyWinsOnEqualPrefix`): whitelist and blacklist both `10.1.0.0/16` -> `10.1.2.0/24` is rejected.

Other cases:

| Case | Result |
|---|---|
| `192.168.1.0/24` with `available=[10.0.0.0/8]` (even if whitelisted) | rejected, not inside any permitted range (`whitelistDoesNotExtendAvailable`) |
| `10.0.0.0/8` with `available=[10.1.0.0/16]`, admin | rejected, larger than the class |
| `10.1.2.3/24` | rejected, `did you mean 10.1.2.0/24` |
| `127.0.0.1`, `239.1.1.1`, `240.0.0.0/4`, `128.0.0.0/1` (with `available=[0.0.0.0/0]`) | rejected, reserved |
| `10.1.0.0/16` as user, default min prefix | rejected, `smallest allowed prefix is /24` |
| Existing tunnel `A1B2` = `10.5.0.0/24`; request `10.5.0.128/25` | rejected, names `A1B2` |
| Existing tunnel `C3D4` = `10.6.6.6/32`; request `10.6.6.0/24` | rejected, names `C3D4` |
| `10.255.255.1`, `10.255.255.0/24`, `10.255.0.0/16` | rejected, point-to-point address; `10.255.255.2` and `10.255.254.0/24` are fine |
| Router has `192.168.88.1/24` (no WGDIR comment); request `192.168.88.0/24` | rejected, router conflict |
| Router has `10.5.5.1/24` commented `WGDIR 0A1B`; request `10.5.5.0/24` | allowed (managed entry ignored) |
| Router has `10.5.5.1/24` commented bare `WGDIR` | rejected (not attributable, so not ignored) |
| Router route `10.9.9.0/24` via a gateway; request `10.9.0.0/16` | rejected (more specific route inside request); route `10.20.0.0/16` does not block `10.20.5.0/24` |
| Router unreachable | rejected, `Cannot verify the address against the router right now` |
| Plans | `10.20.30.5` -> router `10.255.255.1/32`, network `10.20.30.5`, client `10.20.30.5/32`; `10.20.30.4/31` -> `.4/31` and `.5/31`; `10.20.30.0/24` -> `.1/24` and `.2/24`; `10.20.30.0/30` -> `.1/30` and `.2/30` |

The end-to-end test (`ChrEndToEndIT`) additionally confirms against a real router that overlapping `10.77.1.128/25` and blacklisted `10.66.3.4` give HTTP 422.
