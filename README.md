<p align="center">
  <img src="docs/images/banner.svg" alt="WGDirector: self-service WireGuard tunnels on a MikroTik router" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Alacrity-Education/wgdirector/commits/main"><img alt="last commit" src="https://img.shields.io/github/last-commit/Alacrity-Education/wgdirector?style=flat-square"></a>
  <a href="https://github.com/Alacrity-Education/wgdirector/releases/latest"><img alt="last release" src="https://img.shields.io/github/v/release/Alacrity-Education/wgdirector?style=flat-square"></a>
  <a href="https://github.com/Alacrity-Education/wgdirector/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Alacrity-Education/wgdirector/ci.yml?branch=main&style=flat-square&label=ci"></a>
  <a href="https://github.com/Alacrity-Education/wgdirector/actions/workflows/release.yml"><img alt="image build" src="https://img.shields.io/github/actions/workflow/status/Alacrity-Education/wgdirector/release.yml?style=flat-square&label=image"></a>
  <a href="https://github.com/Alacrity-Education/wgdirector/pkgs/container/wgdirector"><img alt="container image on ghcr.io" src="https://img.shields.io/badge/ghcr.io-wgdirector-1659c4?style=flat-square&logo=docker&logoColor=white"></a>
  <img alt="language" src="https://img.shields.io/github/languages/top/Alacrity-Education/wgdirector?style=flat-square">
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/github/license/Alacrity-Education/wgdirector?style=flat-square"></a>
  <img alt="status" src="https://img.shields.io/badge/status-working-green?style=flat-square">
  <img alt="repo size" src="https://img.shields.io/github/repo-size/Alacrity-Education/wgdirector?style=flat-square">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> &middot;
  <a href="deploy/README.md">Deploy</a> &middot;
  <a href="docs/operations.md">Configuration</a> &middot;
  <a href="docs/security-model.md">Security model</a> &middot;
  <a href="#documentation">Docs</a>
</p>

Somebody on your team needs to reach a machine on a lab network. Today that is a ticket, a wait, and a person typing WireGuard commands into a router at the wrong time of day. What if the requester could just fill in a form?

**WGDirector** is that form. People in your organization sign in through OIDC (we use Authentik), and their group membership decides whether they may create **WireGuard tunnels to their own machines**. The app provisions each tunnel on a **MikroTik router** through the RouterOS API, hands the owner a ready-made client config, and keeps checking afterward that nobody has lost access and nobody has quietly edited the router by hand.

It is a Spring Boot 4.1 app on Java 25, server-side rendered with Thymeleaf: every action is a form POST, a redirect and a full page refresh. One small static script adds the copy-to-clipboard and QR popups; there is no JavaScript framework, and the content security policy would not let one in anyway. PostgreSQL stores the state (Flyway migrations), H2 runs the tests.

## What it does

Picture four boxes. The browser talks only to the app. The app talks to three things: the identity provider (who are you, and which groups are you in), the router (make this tunnel real), and the database (remember it).

```mermaid
flowchart LR
    B[Browser] -->|HTTPS, form POSTs| A[WGDirector]
    A -->|OIDC login, groups,<br/>refresh tokens| K[Authentik]
    A -->|RouterOS API<br/>TLS on 8729| M[MikroTik router]
    A -->|JDBC, Flyway| P[(PostgreSQL)]
```

Here is what a user can do, and what the app does about it:

- **Create a tunnel** to a remote network (`10.20.30.0/24`) or a single IP (`10.20.30.5`). The address is checked against rules, other tunnels and the router itself, then provisioned.
- **Enable and disable** it. Disabling removes the router entries and keeps the database record.
- **Download or copy a client config** as wg-quick or systemd-networkd, or scan it as a QR code in a popup. Owner only, and every download is audited.
- **Run diagnostics**: the peer's last handshake and a ping from the router.
- **Wait for approval**, if they belong to the approval group. More on that below.

Admins see and manage everyone's tunnels. Two background jobs keep the whole thing honest: a membership re-check every 30 minutes and a nightly scrub of the router.

## A look around

Users get a handful of big tiles, one per device, coloured by state: green is up, grey is off, amber waits for an admin.

<p align="center"><img src="docs/images/screenshot-tunnels.png" alt="My tunnels: three tunnel tiles (enabled, disabled, pending approval) and a New tunnel tile" width="900"></p>

Opening a tunnel splits the page in two. The left column is for doing things: disable or enable, run diagnostics (last handshake, traffic, a ping from the router) and read the details. The right column is the client side: each config format has a download button and a copy button, the QR code opens in a popup for the phone app, and the recent events sit underneath.

<p align="center"><img src="docs/images/screenshot-tunnel.png" alt="A tunnel page: manage, diagnostics result and details on the left; client configuration downloads, QR code and recent events on the right" width="900"></p>

The look borrows from [ArtCraft](https://getartcraft.com/): warm paper, square corners, hairline rules, Archivo and Inter (self-hosted, SIL OFL) and uppercase mono labels. The screenshots show demo data.


> [!NOTE]
> **Two words you'll need.** A **tunnel** here is one WireGuard interface with one peer and one IP address on the router. The **remote network** is whatever sits on the far end: a single host or a whole subnet.

## Quick start

We will run the app on your machine against a throwaway router. You need Java 25 (the Maven wrapper brings the rest), Docker for PostgreSQL, and, for the router fixture, QEMU with KVM.

### 1. Start the database

```sh
docker compose up -d db              # PostgreSQL 17 only, on 127.0.0.1:5432
```

The port is `127.0.0.1:${WGDIRECTOR_DB_PORT:-5432}`, so it never leaves your machine.

### 2. Start a router

`dev/chr` holds a script-driven MikroTik CHR VM (RouterOS 7.25.3, 1 vCPU, 512 MB, QEMU) with the API on `127.0.0.1:18728`. The first run downloads the image.

```sh
cd dev/chr
./start.sh && ./provision.sh         # idempotent; provision waits for boot
python3 -I api_check.py              # optional smoke test
```

`dev/chr/README.md` has the rest of the table: API-SSL on 18729, SSH on 12222, WebFig on 18080, an app user `wgdirector` / `wgdirector-dev` (in the same restricted `wgdirector` group that production should use, see below), and `./stop.sh --reset` for a factory-fresh router.

### 3. Run the app with environment variables

```sh
cp .env.example .env && $EDITOR .env
set -a; . ./.env; set +a
export WGDIRECTOR_ROUTER_HOST=127.0.0.1 WGDIRECTOR_ROUTER_PORT=18728 \
       WGDIRECTOR_ROUTER_TLS=false WGDIRECTOR_ROUTER_ALLOW_INSECURE=true \
       WGDIRECTOR_ROUTER_USERNAME=wgdirector WGDIRECTOR_ROUTER_PASSWORD=wgdirector-dev
./mvnw spring-boot:run
```

Session cookies are `Secure`, so for plain-http logins use `http://localhost:8080` (browsers treat localhost as a secure context) or put a TLS proxy in front.

> [!WARNING]
> **Careful: the CHR speaks plain API.** The app refuses `tls=false` unless you also set `allow-insecure=true`, because over plain API the router password and the WireGuard private keys travel in the clear. Fine on a loopback VM. Never in production.

### 4. Or skip the identity provider

Startup performs OIDC issuer discovery, so a missing Authentik means a failed boot. For development you can point the registration at explicit endpoints instead of an issuer (an empty `ISSUER_URI` is rejected by Spring).

```sh
docker build -t wgdirector:dev .
P=SPRING_SECURITY_OAUTH2_CLIENT_PROVIDER_DEVIDP
docker run --rm --network host --read-only --tmpfs /tmp \
  -e SPRING_SECURITY_OAUTH2_CLIENT_REGISTRATION_AUTHENTIK_PROVIDER=devidp \
  -e ${P}_AUTHORIZATION_URI=https://idp.invalid/authorize -e ${P}_TOKEN_URI=https://idp.invalid/token \
  -e ${P}_JWK_SET_URI=https://idp.invalid/jwks -e ${P}_USER_INFO_URI=https://idp.invalid/userinfo \
  -e ${P}_USER_NAME_ATTRIBUTE=preferred_username \
  -e WGDIRECTOR_DB_URL=jdbc:postgresql://127.0.0.1:5432/wgdirector \
  -e WGDIRECTOR_ROUTER_TLS=false -e WGDIRECTOR_ROUTER_ALLOW_INSECURE=true \
  wgdirector:dev
```

The app starts, `/actuator/health` reports UP and `/` redirects to `/oauth2/authorization/authentik`. Logging in is impossible, which is the point: this is for poking at health checks and startup, not for using the app.

### Real setup: Authentik

1. Create an **OAuth2/OpenID Provider**, client type confidential. Put the client id and secret in `WGDIRECTOR_OIDC_CLIENT_ID` and `WGDIRECTOR_OIDC_CLIENT_SECRET`.
2. Set the redirect URI (strict) to `https://<host>/login/oauth2/code/authentik`.
3. Put the issuer, `https://auth.example.org/application/o/<slug>/`, in `WGDIRECTOR_OIDC_ISSUER_URI`, trailing slash included.
4. Select the scopes `openid`, `profile`, `email` and `offline_access`, plus a groups mapping. The app requests `openid,profile,email,groups,offline_access`. Authentik's default `profile` mapping already emits `groups`. To control the claim yourself, create a scope mapping (Customization, Property Mappings, Scope Mapping) named `groups` and attach it to the provider:
   ```python
   return {"groups": [g.name for g in request.user.ak_groups.all()]}
   ```
   If you name the claim something else, set `wgdirector.security.groups-claim`.
5. Create the groups `wgdirector-users`, `wgdirector-requesters` and `wgdirector-admins` (or map existing groups with `wgdirector.security.user-groups`, `approval-groups` and `admin-groups`, each a list) and bind the application to them.

`offline_access` is not decoration. The membership re-check redeems the refresh token stored at login (`membership.source: oidc-refresh`); without it the app cannot see group changes. The alternative is `membership.source: authentik-api` with `membership.authentik.base-url` and an API token (`token` or `token-command`) belonging to a user who can read users and groups.

### Real setup: the router

Make a restricted API user:

```routeros
/user group add name=wgdirector policy=read,write,api,test
/user add name=wgdirector group=wgdirector password="<strong password>"
```

`test` is there for the ping diagnostic. Leave out `sensitive`: without it the router shows secrets as `*****`, which WGDirector handles (the scrub checks the router's private key through its public key), and the API user can't read your other WireGuard keys or PPPoE passwords. Prefer API-SSL on 8729 with a certificate, locked to the app's address:

```routeros
/ip service set api-ssl certificate=<cert> disabled=no address=<app-ip>/32
/ip service set api disabled=yes
```

Then set `WGDIRECTOR_ROUTER_PORT=8729` and `WGDIRECTOR_ROUTER_TLS=true`. For a self-signed or private-CA certificate, add `WGDIRECTOR_ROUTER_TLS_TRUST_CERTIFICATE=/path/ca.pem`. If you must use plain `api` (8728), keep it on a trusted network.

On the firewall, allow inbound UDP on the WireGuard listen-port range (51820 to 52819 by default) on the WAN, and allow the API port from the app's IP only. Forwarding rules between the tunnel interfaces and your networks are yours to write: WGDirector manages interfaces, peers and addresses, nothing else.

**Router credentials** resolve in this order: an explicit `username` or `password`, otherwise the stdout of `username-command` or `password-command`. Commands run through `/bin/sh -c`, the output is trimmed, cached for `credentials-cache-ttl` (10 minutes) and never logged:

```sh
WGDIRECTOR_ROUTER_PASSWORD_COMMAND='curl -fsS -H "Authorization: Bearer $(cat /run/secrets/vault-token)" https://vault.example.org/v1/secret/data/router | jq -r .data.data.password'
```

The Docker image ships `/bin/sh`, busybox `wget` and `curl`, but not `jq`. Use `sed`, or a secret store that returns plain text.

## How a tunnel maps onto the router

Each tunnel is exactly three objects on the router, and all three carry the comment **`WGDIR XXXX`**, where `XXXX` is the tunnel's random hex id (4 to 6 upper-case digits, for example `WGDIR 0A1B`). That comment is the identity. Delete, scrub and diagnostics all find entries by it, never by remembered ids.

1. A **WireGuard interface** named `wgdir-<hex>` (the prefix is `router.interface-prefix`), with the lowest free listen port in 51820 to 52819 and an MTU of 1420. "Free" means free in the database and on the router, managed or not.
2. A **peer** on that interface: the client's public key (and a preshared key if requested), with `allowed-address` set to the remote network.
3. An **IP address** on the interface.

A disabled tunnel has no router entries at all. Enabling recreates them from the database, and if any of the three fails the provisioner rolls the others back by comment.

The address part depends on what you asked for. These two rows come straight from `AddressPlan` and the plan tests in `AddressPolicyServiceTest`:

| Request | Router `/ip/address` | Client address | Peer `allowed-address` |
|---|---|---|---|
| `10.20.30.0/24` | `10.20.30.1/24`, no `network` | `10.20.30.2/24` | `10.20.30.0/24` |
| `10.20.30.5` (a `/32`) | `10.255.255.1/32` with `network=10.20.30.5` | `10.20.30.5/32` | `10.20.30.5/32` |

For a subnet, the router takes the first usable host and the client takes the second. A `/31` is the one special case: the two addresses of the pair, so `10.20.30.4/31` gives the router `10.20.30.4/31` and the client `10.20.30.5/31`.

For a single IP there is no subnet to split, so the router uses a **point-to-point** address, `10.255.255.1` by default (`addressing.ptp-router-address`), as a `/32` whose `network` is the remote IP. Every single-IP tunnel reuses the same router-side address on its own interface. That only works because nothing may ever be allocated inside it, which is why a request that contains `10.255.255.1` is rejected.

Put together, the subnet example for a tunnel with id `0A1B` is these three entries (keys elided, port is whatever was free):

```routeros
/interface/wireguard add name=wgdir-0A1B listen-port=51820 mtu=1420 comment="WGDIR 0A1B"
/interface/wireguard/peers add interface=wgdir-0A1B public-key=<client key> allowed-address=10.20.30.0/24 comment="WGDIR 0A1B"
/ip/address add address=10.20.30.1/24 interface=wgdir-0A1B comment="WGDIR 0A1B"
```

Those lines illustrate the attributes in `DesiredEntries`; the app speaks the API protocol, not the CLI. The generated client config also routes `client.allowed-ips` (default `10.0.0.0/8`) plus the router's own address as a `/32`.

> [!TIP]
> **The big idea:** the database is the plan and the router is the reality. `DesiredEntries` is the single definition of what an enabled tunnel looks like, and both provisioning and the nightly scrub read it.

## The addressing rules

The checks run in a fixed order, and the first failure wins:

1. The input must be IPv4, with no host bits set (`10.1.2.3/24` gets "did you mean 10.1.2.0/24"). A bare IP means `/32`.
2. It must not overlap `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16` or `224.0.0.0/3` (multicast, reserved, broadcast).
3. Non-admins may not ask for a network bigger than `addressing.min-user-prefix` (default `/24`).
4. It must pass the **whitelist and blacklist** rules below.
5. It must not contain the router's point-to-point address.
6. It must not overlap any other tunnel's remote network.
7. With `addressing.check-router` on (the default), it must not collide with a non-WGDIR `/ip/address` on the router, or with a more specific non-default route that is not via a WGDIR interface. If the router cannot be read, the request fails closed.

If you'd rather not have users pick networks at all, set `addressing.auto-allocate-pool` (say `10.12.31.0/24`): every new tunnel then gets the next free `/30` of it, the router on `.1` and the client on `.2`, after passing the same checks. Only admins can still name a network. Details in [docs/addressing-policy.md](docs/addressing-policy.md#automatic-assignment).

Rules 4 and 6 are the interesting ones. Think of `available` as the playing field (its entries are allow rules themselves), with whitelist and blacklist entries as patches painted on it. The **most specific patch wins**: the longest matching prefix decides, and on an equal prefix the blacklist wins. A whitelist cannot grow the field, so an entry outside `available` changes nothing. And a request that *contains* a more specific blacklisted network is denied even though no single address in it was named.

Here is the layered setup from the tests: `available: [10.0.0.0/8]`, `whitelist: [10.10.5.0/24]`, `blacklist: [10.10.0.0/16]`.

| Request | Result | Why |
|---|---|---|
| `10.20.0.0/24` | allowed | inside `available`, no list matches |
| `10.10.6.0/24` | denied | inside the blacklisted `/16` |
| `10.10.0.0/16` | denied | that is the blacklisted network |
| `10.10.5.0/25` | allowed | the whitelisted `/24` is more specific than the blacklisted `/16` |
| `10.0.0.0/12` | denied | contains blacklisted `10.10.0.0/16` |
| `192.168.1.0/24` | denied | outside `available` |

The overlap rule works the same way, in both directions. With tunnels `A1B2` on `10.5.0.0/24` and `C3D4` on `10.6.6.6/32`, a request for `10.5.0.128/25` is rejected (it is inside A1B2), `10.6.6.0/24` is rejected (it contains C3D4), and `10.5.1.0/24` goes through. The error names the tunnel id but never the owner.

All of this happens once, at creation. **A tunnel's addresses are immutable**: the application never updates them, and a PostgreSQL trigger refuses the update even if someone tries.

> [!WARNING]
> **The catch:** if you want different addresses, delete the tunnel and create a new one. We chose that over a rename-in-place because the router, the client config and the overlap checks would all have to agree on the change at the same moment.

## Roles and the approval flow

Three groups, mapped by name from the groups claim:

| Group (default) | Property | Can do |
|---|---|---|
| `wgdirector-users` | `security.user-groups` | Create and manage their own tunnels, up to `max-tunnels-per-user` (10; 0 means unlimited) |
| `wgdirector-requesters` | `security.approval-groups` | Create tunnels, but each one waits for an admin; at most `max-pending-per-user` (2) at a time |
| `wgdirector-admins` | `security.admin-groups` | Everything above without the limits, plus see, approve, pin and disable anyone's tunnel |

Being in the user or admin group beats being in the approval group: a requester who is also a user needs no approval.

The approval flow is short. A requester creates a tunnel, which is saved as **not approved, not enabled**, reason `PENDING_APPROVAL`. An admin presses Approve, and approving provisions it on the router and enables it in one step. From then on the owner can switch it on and off freely. The database enforces the rule too: a check constraint says an unapproved tunnel can never be enabled.

Admins are not all-powerful in one respect, on purpose: **only the owner can download a client config**, because it contains the private key. Admins are refused, and every successful download is audited. Admins also have a page with "run the scrub now" and "run the membership check now" buttons.

## Background jobs

Two jobs run inside the app (it assumes a single instance).

**Membership re-check**, every 30 minutes (`membership.check-interval`), first run two minutes after start. For **every** known user (not just tunnel owners, because the flags drive live authorization) it re-reads the groups through the configured source and refreshes the role flags. Owners of enabled tunnels with no user row at all are disabled as unknown. Anyone who has lost every authorized group gets their enabled tunnels disabled: router entries removed, reason `PERMISSION_REVOKED`, audit event written. The job **never re-enables anything**, and neither can the owner: a tunnel disabled that way (or by an admin) can only be re-enabled by an admin. It also retries router cleanups that failed earlier.

If the identity provider cannot be reached, the user's state is kept for a while and then the job **fails closed**. Once the last successful verification is older than `membership.max-staleness` (2 hours), the user is treated as having lost access. A user with enabled tunnels but no stored refresh token is also revoked by default (`revoke-without-refresh-token: true`).

**Router scrub**, nightly at 03:30 (`scrub.cron`, `0 30 3 * * *`, in the JVM's time zone; `-` disables it). It reads the three router menus, groups entries by their `WGDIR` comment and compares them with the database. Every divergence is logged at WARN, for example `entry WGDIR 0A1B has been manually modified (...)`. With `scrub.correct: true` (the default) it recreates missing entries, restores modified ones, removes duplicates and deletes orphans that no tunnel owns. With `correct: false` it only reports.

> [!WARNING]
> **Careful: pinned means hands off.** An admin can pin a tunnel. The scrub still reports drift on a pinned tunnel, but does not overwrite it, not even to recreate a missing entry. Pinning protects only enabled tunnels: leftover entries of a disabled tunnel, and orphans, are removed regardless.

## Security posture, in brief

The hardening came from two independent security reviews. The short version:

- **Browser side.** A strict content security policy (`script-src 'self'`, `frame-ancestors 'none'`, `form-action 'self'`), HSTS for a year, `X-Frame-Options: DENY`, a same-origin referrer policy, `nosniff`, and CSRF tokens on every POST. Session cookies are HttpOnly, Secure and SameSite=Lax, and sessions have an absolute lifetime of 8 hours (`max-session-age`), after which the user logs in again and the groups are re-read.
- **Authorization.** Roles live in the database and are refreshed by the membership job. The session is only an upper bound, and `/admin/**` needs both the session role and the live admin flag.
- **Fail closed.** Unreachable router during an address check, a port allocation or a membership lookup that has gone stale all end in "no".
- **Quiet errors.** Stack traces are never returned. Router error text goes to the log and to an admin-only `last error` field, never to the user.
- **Config downloads.** Owner only, audited, `Cache-Control: no-store`. The QR code loads only when its popup is opened.
- **Audit trail.** Creates, enables, disables, approvals, downloads, scrub corrections and revocations are recorded.

> [!WARNING]
> **Honest note: secrets are stored in plaintext, by requirement.** WireGuard private keys, preshared keys and the stored OIDC refresh tokens sit unencrypted in PostgreSQL. Protect the database, its volume and its backups. The compose file binds it to `127.0.0.1` for that reason. Router credentials and tokens are never logged; prefer `password-command` and API-SSL with a restricted API user.

`docs/security-model.md` lists each finding and the fix that answered it.

## Configuration

Every setting lives under `wgdirector.*` in `src/main/resources/application.yml` and can be overridden by environment variables through Spring Boot's relaxed binding: `wgdirector.router.endpoint-host` becomes `WGDIRECTOR_ROUTER_ENDPOINT_HOST` (the `.env.example` also offers the shorter `WGDIRECTOR_ENDPOINT_HOST`). Lists take indexes:

```sh
WGDIRECTOR_ADDRESSING_BLACKLIST_0=10.10.0.0/16
WGDIRECTOR_ADDRESSING_BLACKLIST_1=10.0.0.0/16
```

Setting any index replaces the whole list from `application.yml`. The ones you will touch first:

| Property | Default | What it does |
|---|---|---|
| `security.user-groups` / `approval-groups` / `admin-groups` | `wgdirector-users` / `wgdirector-requesters` / `wgdirector-admins` | The three roles; each a list of existing group names (comma-separated in env vars), membership of any one counts |
| `security.max-tunnels-per-user` | `10` | Tunnel cap for non-admins (0 = unlimited) |
| `addressing.available` | `[10.0.0.0/8]` | Where tunnels may live |
| `addressing.whitelist` / `blacklist` | empty | Patches on top of `available`, most specific wins |
| `addressing.min-user-prefix` | `24` | Biggest network a non-admin may request |
| `router.host` / `port` / `tls` | `127.0.0.1` / `8729` / `true` | RouterOS API connection |
| `router.allow-insecure` | `false` | Must be `true` to start with `tls=false` or `tls-verify=false` (dev only) |
| `addressing.check-router` | `true` | Reject networks that collide with the router's own addresses and routes |
| `addressing.auto-allocate-pool` | empty | Hand out addresses automatically: each new tunnel gets the next free block of this pool |
| `addressing.auto-allocate-prefix` | `30` | Size of those blocks |
| `addressing.ptp-router-address` | `10.255.255.1` | Router side of single-IP tunnels |
| `security.max-pending-per-user` / `max-session-age` | `2` / `8h` | Pending approvals per requester, absolute session lifetime |
| `router.endpoint-host` | `vpn.example.org` | The `Endpoint` that clients dial |
| `router.listen-port-min` / `max` | `51820` / `52819` | Port range for tunnel interfaces |
| `client.allowed-ips` | `[10.0.0.0/8]` | What generated client configs route into the tunnel |
| `membership.source` | `oidc-refresh` | Or `authentik-api` |
| `membership.check-interval` / `max-staleness` | `30m` / `2h` | How often, and how long to tolerate IdP errors |
| `scrub.cron` / `correct` | `0 30 3 * * *` / `true` | When the scrub runs, and whether it fixes or only reports |

The full reference, with every property and its environment variable, is in [docs/operations.md](docs/operations.md), and `.env.example` lists every variable.

## Docker and releases

The Dockerfile is a multi-stage build. A Temurin 25 JDK on Alpine compiles the app, splits the Spring Boot jar into layers and builds a `jlink` runtime with only the modules the app needs. The final image is `alpine:3` plus that runtime, `curl` and `ca-certificates`: about **111 MB**, as `docker images` reports for the locally built `wgdirector:dev`. We use Alpine rather than distroless because password commands run through `/bin/sh`.

It runs as uid 10001, works with a read-only root filesystem (only `/tmp` is writable) and has a healthcheck on `/actuator/health/liveness`.

```sh
docker build -t wgdirector:dev .
docker run --rm --read-only --tmpfs /tmp -p 127.0.0.1:8080:8080 --env-file .env wgdirector:dev
```

**To deploy a release**, use the template in [`deploy/`](deploy/README.md): the published image, a PostgreSQL reachable only from the app, required settings enforced by Compose, and upgrade/backup steps.

For a locally built stack in containers, `docker compose --profile app up -d --build` starts the database and the app with `read_only`, a tmpfs `/tmp`, `cap_drop: [ALL]` and `no-new-privileges`. It listens on `127.0.0.1:8080`. Put a TLS-terminating reverse proxy in front; `server.forward-headers-strategy=framework` honors `X-Forwarded-*`.

**CI** (`.github/workflows/ci.yml`) runs `./mvnw -B verify` and a Docker build on pushes and pull requests to `main`. **Releases** (`release.yml`) run when a GitHub release is published, or by hand: they build `linux/amd64` and `linux/arm64`, push `ghcr.io/alacrity-education/wgdirector` with tags `{{version}}`, `{{major}}.{{minor}}` and `latest`, and attach a provenance attestation. `scripts/verify-release.sh [version]` creates a test release, watches the workflow and pulls the image anonymously to prove it works.

> [!NOTE]
> **GHCR visibility.** A package pushed from an organization repository may start out private, and GitHub has no REST API to change package visibility. After the first publish, make it public by hand: organization `alacrity-education`, Packages, `wgdirector`, Package settings, Danger Zone, Change visibility, Public. Then check the package is connected to the repository (Package settings, Connect repository) so it inherits the README and license.

## Testing

```sh
./mvnw test                          # unit and web tests, H2, no containers
./mvnw -q -DskipTests package        # build the jar
```

The unit tests cover the address policy, the membership sources and job, the scrub, diagnostics, client config rendering, the RouterOS wire codec against a fake server, security configuration and the web controllers. None of them need a router.

The real thing is `ChrEndToEndIT`: a full Spring context against real PostgreSQL and the real CHR VM from `dev/chr`. It skips itself unless `WGDIR_CHR_TEST=1`, which is also why CI stays green without a router:

```sh
WGDIRECTOR_DB_PORT=55432 docker compose up -d db
dev/chr/start.sh && dev/chr/provision.sh
WGDIR_CHR_TEST=1 ./mvnw test -Dtest=ChrEndToEndIT
```

The same switch enables `RouterOsApiClientIT`, which exercises the API client against the CHR directly. Details are in [docs/testing.md](docs/testing.md).

## Documentation

The deeper pages live in `docs/`:

- [Architecture](docs/architecture.md): packages, request flow and how the pieces fit.
- [Router model](docs/router-model.md): the three objects per tunnel, in full.
- [Addressing policy](docs/addressing-policy.md): every rule and every error message.
- [Security model](docs/security-model.md): threats, findings from the two reviews, and what is stored where.
- [Background jobs](docs/background-jobs.md): the membership check and the scrub, step by step.
- [Client config and diagnostics](docs/client-config-and-diagnostics.md): the three export formats, handshake and ping.
- [Operations](docs/operations.md): the full configuration reference and running it for real.
- [Testing](docs/testing.md): the test layout and the end-to-end setup.

## License

WGDirector is licensed under the GNU Affero General Public License, version 3 or (at your option) any later version (AGPL-3.0-or-later). See [LICENSE](LICENSE). If you run a modified version as a network service, you must offer its source to the users of that service.

## References

### What it does and how it talks to the router
- [RouterOS API (MikroTik documentation)](https://help.mikrotik.com/docs/spaces/ROS/pages/47579160/API)
- [WireGuard on RouterOS (MikroTik documentation)](https://help.mikrotik.com/docs/spaces/ROS/pages/69664792/WireGuard)

### Client configs
- [WireGuard quick start](https://www.wireguard.com/quickstart/)
- [wg-quick(8) manual page](https://man7.org/linux/man-pages/man8/wg-quick.8.html)
- [systemd.netdev, including the WireGuard section (freedesktop.org)](https://www.freedesktop.org/software/systemd/man/latest/systemd.netdev.html)

### Identity
- [Authentik documentation](https://docs.goauthentik.io/)
- [Authentik OAuth2 provider](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/)
- [Spring Security: OAuth2 login core configuration](https://docs.spring.io/spring-security/reference/servlet/oauth2/login/core.html)

### Spring and packaging
- [Spring Boot documentation](https://docs.spring.io/spring-boot/index.html)
- [Spring Boot externalized configuration and relaxed binding](https://docs.spring.io/spring-boot/reference/features/external-config.html)
- [Configuring a package's access control and visibility (GitHub Docs)](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility)
