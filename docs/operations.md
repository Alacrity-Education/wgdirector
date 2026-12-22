# Operations

## Configuration reference

All settings are `wgdirector.*` (record `WgDirectorProperties`). Environment variables use Spring relaxed binding: upper-case, dots and dashes become underscores (`wgdirector.router.endpoint-host` -> `WGDIRECTOR_ROUTER_ENDPOINT_HOST`). Lists use indexes (`WGDIRECTOR_ADDRESSING_BLACKLIST_0=...`); setting any index replaces the whole list from `application.yml`. Where `application.yml` defines an explicit placeholder variable, it is shown in the env column (the generic relaxed name works too and takes precedence over the file). The defaults shown are the effective ones (`application.yml` overrides the record default).

### `wgdirector.security`

| Property | Env var | Default | Meaning |
|---|---|---|---|
| `groups-claim` | `WGDIRECTOR_SECURITY_GROUPS_CLAIM` | `groups` | Claim carrying the groups (array or comma-separated string) |
| `user-groups` | `WGDIRECTOR_SECURITY_USER_GROUPS` | `wgdirector-users` | List (comma-separated in env); members of any may create/manage their own tunnels |
| `admin-groups` | `WGDIRECTOR_SECURITY_ADMIN_GROUPS` | `wgdirector-admins` | List; members of any manage all tunnels |
| `approval-groups` | `WGDIRECTOR_SECURITY_APPROVAL_GROUPS` | `wgdirector-requesters` | List; members may create tunnels that need admin approval (ignored if also in a user/admin group) |

Group names match exactly (case-sensitive); one group may appear in several lists (e.g. `ItAdmins` as both user and admin group). Since 0.1.3; the singular `user-group`/`admin-group`/`approval-group` of 0.1.0-0.1.2 are no longer read.
| `registration-id` | `WGDIRECTOR_SECURITY_REGISTRATION_ID` | `authentik` | Spring client registration id used for login and token refresh |
| `max-tunnels-per-user` | `WGDIRECTOR_SECURITY_MAX_TUNNELS_PER_USER` | `10` | Tunnel cap for non-admins (0 = unlimited) |
| `max-pending-per-user` | `WGDIRECTOR_SECURITY_MAX_PENDING_PER_USER` | `2` | Max unapproved tunnels per requester |
| `max-session-age` | `WGDIRECTOR_SECURITY_MAX_SESSION_AGE` | `8h` | Absolute session lifetime |

### `wgdirector.addressing`

| Property | Env var | Default | Meaning |
|---|---|---|---|
| `available` | `WGDIRECTOR_ADDRESSING_AVAILABLE_0`.. | `[10.0.0.0/8]` | Permitted address classes |
| `whitelist` | `WGDIRECTOR_ADDRESSING_WHITELIST_0`.. | `[]` | Allow rules inside blacklisted space |
| `blacklist` | `WGDIRECTOR_ADDRESSING_BLACKLIST_0`.. | `[]` | Deny rules |
| `ptp-router-address` | `WGDIRECTOR_ADDRESSING_PTP_ROUTER_ADDRESS` | `10.255.255.1` | Router address for /32 tunnels |
| `min-user-prefix` | `WGDIRECTOR_ADDRESSING_MIN_USER_PREFIX` | `24` | Largest network a non-admin may request |
| `check-router` | `WGDIRECTOR_ADDRESSING_CHECK_ROUTER` | `true` | Reject overlap with foreign router addresses/routes |
| `auto-allocate-pool` | `WGDIRECTOR_ADDRESSING_AUTO_ALLOCATE_POOL` | empty (off) | Assign each new tunnel the next free block of this pool; users no longer choose a network (admins may) |
| `auto-allocate-prefix` | `WGDIRECTOR_ADDRESSING_AUTO_ALLOCATE_PREFIX` | `30` | Size of the assigned blocks (/30: router `.1`, client `.2`) |

### `wgdirector.router`

| Property | Env var | Default | Meaning |
|---|---|---|---|
| `host` | `WGDIRECTOR_ROUTER_HOST` | `127.0.0.1` | RouterOS API host |
| `port` | `WGDIRECTOR_ROUTER_PORT` | `8729` | 8729 API-SSL, 8728 plain |
| `tls` | `WGDIRECTOR_ROUTER_TLS` | `true` | Use TLS |
| `tls-verify` | `WGDIRECTOR_ROUTER_TLS_VERIFY` | `true` | Verify certificate and hostname |
| `tls-trust-certificate` | `WGDIRECTOR_ROUTER_TLS_TRUST_CERTIFICATE` | empty | PEM CA/self-signed cert to trust (replaces the JVM trust store) |
| `username` | `WGDIRECTOR_ROUTER_USERNAME` | empty | API user |
| `password` | `WGDIRECTOR_ROUTER_PASSWORD` | empty | API password |
| `password-command` | `WGDIRECTOR_ROUTER_PASSWORD_COMMAND` | empty | Shell command whose stdout is the password (used when `password` is empty) |
| `username-command` | `WGDIRECTOR_ROUTER_USERNAME_COMMAND` | none | Same for the username |
| `command-timeout` | `WGDIRECTOR_ROUTER_COMMAND_TIMEOUT` | `30s` | Timeout of the credential commands (not of router commands) |
| `connect-timeout` | `WGDIRECTOR_ROUTER_CONNECT_TIMEOUT` | `10s` | TCP connect timeout |
| `read-timeout` | `WGDIRECTOR_ROUTER_READ_TIMEOUT` | `30s` | Per router command deadline |
| `credentials-cache-ttl` | `WGDIRECTOR_ROUTER_CREDENTIALS_CACHE_TTL` | `10m` | Cache of command-derived credentials |
| `endpoint-host` | `WGDIRECTOR_ENDPOINT_HOST` | `vpn.example.org` | Public host/IP clients use as Endpoint |
| `listen-port-min` | `WGDIRECTOR_ROUTER_LISTEN_PORT_MIN` | `51820` | Start of the WireGuard listen-port range |
| `listen-port-max` | `WGDIRECTOR_ROUTER_LISTEN_PORT_MAX` | `52819` | End of the range (inclusive) |
| `interface-prefix` | `WGDIRECTOR_ROUTER_INTERFACE_PREFIX` | `wgdir-` | Interface name prefix (`wgdir-0A1B`) |
| `mtu` | `WGDIRECTOR_ROUTER_MTU` | `1420` | MTU for the interface and client configs |
| `allow-insecure` | `WGDIRECTOR_ROUTER_ALLOW_INSECURE` | `false` | Permit `tls=false`/`tls-verify=false`. Development only |

### `wgdirector.client`

| Property | Env var | Default | Meaning |
|---|---|---|---|
| `allowed-ips` | `WGDIRECTOR_CLIENT_ALLOWED_IPS_0`.. | `[10.0.0.0/8]` | Client `AllowedIPs` |
| `dns` | `WGDIRECTOR_CLIENT_DNS_0`.. | `[]` | Client DNS servers |
| `persistent-keepalive` | `WGDIRECTOR_CLIENT_PERSISTENT_KEEPALIVE` | `25` | Seconds; 0 omits it |

### `wgdirector.membership`

| Property | Env var | Default | Meaning |
|---|---|---|---|
| `check-interval` | `WGDIRECTOR_MEMBERSHIP_CHECK_INTERVAL` | `30m` | Fixed delay between checks |
| `source` | `WGDIRECTOR_MEMBERSHIP_SOURCE` | `oidc-refresh` | `oidc-refresh` or `authentik-api` |
| `authentik.base-url` | `WGDIRECTOR_MEMBERSHIP_AUTHENTIK_BASE_URL` | none | Authentik base URL (required for `authentik-api`) |
| `authentik.token` | `WGDIRECTOR_MEMBERSHIP_AUTHENTIK_TOKEN` | none | API token |
| `authentik.token-command` | `WGDIRECTOR_MEMBERSHIP_AUTHENTIK_TOKEN_COMMAND` | none | Shell command printing the token (used when `token` is empty) |
| `revoke-without-refresh-token` | `WGDIRECTOR_MEMBERSHIP_REVOKE_WITHOUT_REFRESH_TOKEN` | `true` | oidc-refresh: no stored refresh token = treat as revoked |
| `max-staleness` | `WGDIRECTOR_MEMBERSHIP_MAX_STALENESS` | `2h` | Fail closed when not verified for longer |

### `wgdirector.scrub`

| Property | Env var | Default | Meaning |
|---|---|---|---|
| `cron` | `WGDIRECTOR_SCRUB_CRON` | `0 30 3 * * *` | Spring cron; `-` disables |
| `correct` | `WGDIRECTOR_SCRUB_CORRECT` | `true` | Correct divergence (false = log only) |

### Non-`wgdirector` settings you will need

| Purpose | Env var | Default |
|---|---|---|
| DB URL / user / password | `WGDIRECTOR_DB_URL`, `WGDIRECTOR_DB_USER`, `WGDIRECTOR_DB_PASSWORD` | `jdbc:postgresql://127.0.0.1:5432/wgdirector`, `wgdirector`, `wgdirector` |
| OIDC client id / secret | `WGDIRECTOR_OIDC_CLIENT_ID`, `WGDIRECTOR_OIDC_CLIENT_SECRET` | `wgdirector`, `change-me` (change it) |
| OIDC issuer | `WGDIRECTOR_OIDC_ISSUER_URI` | `https://auth.example.org/application/o/wgdirector/` (trailing slash, must match exactly) |

Fixed in `application.yml`: port 8080, `forward-headers-strategy=framework`, session timeout 8h, cookie `HttpOnly`/`Secure`/`SameSite=Lax`, actuator exposure `health` only with probes. Startup fails fast on bad address lists, an empty `available`, a bad ptp address, or insecure router settings without `allow-insecure`. Startup performs OIDC issuer discovery, so the IdP must be reachable.

## Docker image

`Dockerfile`, multi-stage:

1. `eclipse-temurin:25-jdk-alpine`: resolve dependencies, build the jar (`-Dmaven.test.skip=true`), extract Spring Boot layers, `jdeps` + `jlink` a minimal runtime (plus a fixed list of reflectively loaded modules: TLS EC, JNDI, JDBC, JMX, SPNEGO, ImageIO for QR).
2. `alpine:3` + `curl` + `ca-certificates`, runtime copied in. Not distroless on purpose: `*-command` settings run through `/bin/sh`.

Runs as uid/gid 10001, `JAVA_TOOL_OPTIONS=-XX:MaxRAMPercentage=75 -Djava.io.tmpdir=/tmp`, works read-only with a writable `/tmp`, port 8080, healthcheck `wget http://127.0.0.1:8080/actuator/health/liveness` every 30s. The image contains `sh`, busybox `wget` and `curl`, not `jq`.

```sh
docker build -t wgdirector:dev .
docker run --rm --read-only --tmpfs /tmp -p 127.0.0.1:8080:8080 --env-file .env wgdirector:dev
```

## Compose

`compose.yaml`:

| Service | Details |
|---|---|
| `db` | `postgres:17-alpine`, DB/user `wgdirector`, password `${WGDIRECTOR_DB_PASSWORD:-wgdirector}`, published on `127.0.0.1:${WGDIRECTOR_DB_PORT:-5432}`, volume `wgdirector-db`, `pg_isready` healthcheck |
| `app` (profile `app`) | Built from the Dockerfile, `env_file: .env`, `WGDIRECTOR_DB_URL=jdbc:postgresql://db:5432/wgdirector`, published on `127.0.0.1:8080`, `read_only`, tmpfs `/tmp`, `cap_drop: ALL`, `no-new-privileges`, waits for a healthy `db` |

`docker compose up -d db` starts only PostgreSQL; `docker compose --profile app up -d --build` starts the whole stack. Put a TLS-terminating reverse proxy in front of 8080 that sets `X-Forwarded-*` (see [security-model.md](security-model.md#residual-risks)). Run exactly one `app` instance.

## Release process (GHCR)

- `.github/workflows/ci.yml` (push/PR to `main`): Java 25, `./mvnw -B verify` (CHR tests self-skip), then a non-pushing Docker build.
- `.github/workflows/release.yml` runs when a GitHub release is **published** (or manually via `workflow_dispatch`): QEMU + Buildx, login to `ghcr.io` with `GITHUB_TOKEN`, builds `linux/amd64,linux/arm64`, pushes `ghcr.io/alacrity-education/wgdirector` with tags `{{version}}`, `{{major}}.{{minor}}` (semver from the release tag, e.g. `v1.2.3`) and `latest` (release events only); manual runs get a `sha` tag. Build provenance is attested and pushed to the registry.
- Steps: create a release/tag `vX.Y.Z` on `main`, wait for the workflow, then check the image is pullable. `scripts/verify-release.sh [version]` does this end to end (creates the test release `v<version>`, watches the run, tries to set package visibility, pulls anonymously).
- First publish: a new organisation package may be private and GitHub has no REST API to change visibility reliably. Set it to Public in the organisation's Packages settings and connect the repository so it inherits README and licence.

## Authentik setup checklist

1. OAuth2/OpenID provider, confidential client. Client id/secret -> `WGDIRECTOR_OIDC_CLIENT_ID` / `_SECRET`.
2. Strict redirect URI `https://<host>/login/oauth2/code/authentik` (matches `registration-id`).
3. Issuer `https://auth.example.org/application/o/<slug>/` (trailing slash) -> `WGDIRECTOR_OIDC_ISSUER_URI`. The same value is used to validate refreshed ID tokens.
4. Scopes: `openid`, `profile`, `email`, `groups`, `offline_access`. Ensure a mapping emits the groups claim (Authentik's default `profile` mapping emits `groups`; or a custom scope mapping returning `{"groups": [g.name for g in request.user.ak_groups.all()]}`). A different claim name needs `wgdirector.security.groups-claim`.
5. Enable `offline_access` so refresh tokens are issued (needed by `oidc-refresh`; without them users are treated as revoked unless `revoke-without-refresh-token=false`).
6. Groups: `wgdirector-users`, `wgdirector-admins`, and `wgdirector-requesters` if you want the approval workflow (or change the property names). Bind the application to them.
7. `authentik-api` instead: set `membership.source=authentik-api`, `membership.authentik.base-url`, and a token (`token` or `token-command`) of a user allowed to read users and groups.
8. Usernames: users are shown and stored by `preferred_username`; keep it unique and stable (the `authentik-api` source looks users up by it).

## MikroTik setup checklist

1. API user with a restricted group; policies `read, write, api, test` (`test` is needed for ping). Do **not** add `sensitive`: WGDirector does not need it, and it would let the API user read every other secret on the router (other WireGuard private keys, PPPoE passwords). Without it the router masks secrets as `*****`; the scrub then checks the private key through the derived public key and cannot check preshared keys (see [background-jobs.md](background-jobs.md)).

```routeros
/user group add name=wgdirector policy=read,write,api,test
/user add name=wgdirector group=wgdirector password="<strong password>"
```

2. API-SSL with a certificate, restricted to the app address; disable plain API:

```routeros
/ip service set api-ssl certificate=<cert> disabled=no address=<app-ip>/32
/ip service set api disabled=yes
```

3. App: `WGDIRECTOR_ROUTER_PORT=8729`, `WGDIRECTOR_ROUTER_TLS=true`, and for a private CA or self-signed certificate `WGDIRECTOR_ROUTER_TLS_TRUST_CERTIFICATE=/path/ca.pem`. The certificate must match `WGDIRECTOR_ROUTER_HOST` (hostname verification).
4. Firewall: allow UDP `listen-port-min..max` (default 51820-52819) on the WAN; allow the API port only from the app. Forwarding between tunnel interfaces and your networks is yours to define; WGDirector manages only interfaces, peers and addresses.
5. Do not use the `wgdir-` interface prefix or `WGDIR` comments for your own objects (the scrub removes entries carrying a WGDIR id that no tunnel owns). Listen ports in the range already used by other WireGuard interfaces are skipped by the allocator.
6. `/ip/address` and `/ip/route` must be readable by the API user (the create-time conflict check).

## Upgrading and migrations

- Flyway runs at startup (`src/main/resources/db/migration`, currently V1-V3); Hibernate then validates the schema (`ddl-auto=validate`). Never edit an applied migration; add `V<n>__name.sql`.
- Back up the database before upgrading (it holds all keys).
- Stop the old instance before starting the new one (single-instance assumption, JVM-local locks).
- V2 creates a PostgreSQL trigger function and V3 a partial index and check constraint: PostgreSQL only; tests use H2 without Flyway.
- Existing rows: V2 sets `approved=true` for existing tunnels; V3 `requires_approval=false`, `router_cleanup_pending=false`. If you enable the check constraint on a DB with enabled unapproved tunnels the migration would fail (cannot occur through the app).
- Roll back by restoring the backup and the previous image; migrations are not reversible.
- After upgrading, run the scrub from the admin page (run-now button) to confirm the router matches.

## Logs worth alerting on

| Level | Pattern (logger) | Meaning |
|---|---|---|
| ERROR | `Router operation '{}' failed for WGDIR {hex}` | A user-visible router failure (`lastError` is set) |
| ERROR | `Provisioning of WGDIR {hex} failed ... rolling back by comment`, `Rollback of ... incomplete` | Provisioning problem; possible leftovers |
| ERROR | `Router cleanup retry failed for {hex}` / `Router cleanup failed while disabling tunnel` | Entries remain on the router (`router_cleanup_pending`) |
| ERROR | `Membership of user {} could not be verified for > {}` | Fail-closed revocation due to IdP problems |
| WARN | `Disabled tunnel {} of user {}: ...` | Permission revoked |
| WARN | `Membership lookup failed for user ...` (repeated) | IdP/token problem approaching `max-staleness` |
| WARN | `User {} has no refresh token stored` | `offline_access` missing |
| ERROR | `Membership check failed` | Whole job crashed |
| WARN/ERROR | `entry WGDIR ... has been manually modified`, `... is missing`, `orphaned entry`, `Router scrub aborted`, `Router scrub: ... FAILED` (logger `ro.alacrity.wgdirector.scrub`) | Router drift or scrub failure; see [background-jobs.md](background-jobs.md) |
| WARN | `Running with an INSECURE RouterOS API connection`, `RouterOS API TLS certificate verification is DISABLED` | Must never appear in production |
| WARN | `No issuer-uri configured ...; id_token issuer is NOT validated` | Misconfigured registration |
| ERROR | `Failed to sync user after login` | Users logging in without a usable `app_user` row |
| WARN | `Address check against the router failed` | Creates are being rejected because the router is unreadable |
| INFO | logger `AUDIT`: `TUNNEL_DELETE_FAILED`, `PERMISSION_REVOKED`, `SCRUB_DIVERGED`, `CONFIG_DOWNLOADED`, `ROUTER_CLEANUP` | Security-relevant events (also stored in `audit_event`) |

Health: `/actuator/health`, `/actuator/health/liveness`, `/actuator/health/readiness` are public.
