# Security model

## Authentication: OIDC (Authentik)

- Spring Security `oauth2Login`, registration id `authentik` (`wgdirector.security.registration-id`), login page `/oauth2/authorization/authentik`, redirect URI `{baseUrl}/login/oauth2/code/authentik`. Scopes from `application.yml`: `openid,profile,email,groups,offline_access`. Username attribute: `preferred_username`.
- `GroupsOidcUserService` loads the user and **replaces** all IdP authorities with roles derived from the groups claim.
- Groups claim (`wgdirector.security.groups-claim`, default `groups`) is read from the first of: ID token claims, userinfo claims, merged attributes. The value may be a JSON array of strings, or one comma-separated string. Only commas split; spaces are not separators (group names may contain spaces). Each name is trimmed; blanks dropped. Non-string/non-collection values yield no groups. (`GroupMapper.parseGroups` for login, `GroupClaims.parse` for the membership job; same rules.)
- After login `UserSyncAuthenticationSuccessHandler` -> `UserSyncService` upserts the `app_user` row (subject, username, email, display name, groups, refresh token when granted, `last_login_at`, `last_membership_check_at=now`, `may_create`, `is_admin`, `requires_approval`). A sync failure is logged and login still proceeds, but without a usable row the user has no rights (see live authorization).
- `Usernames.resolve`: a blank, `system` (any case) or control-character `preferred_username` is replaced by the `sub`, so nobody can impersonate the `system` actor in audit/ownership.
- Logout: `POST /logout` (CSRF protected), OIDC RP-initiated logout, session invalidated, `JSESSIONID` deleted.
- Session fixation: `changeSessionId`.

## Roles

| Group (property, default) | Roles granted | Effect |
|---|---|---|
| user groups (`user-groups`, default `wgdirector-users`) | `ROLE_USER` | May create and manage own tunnels |
| approval/requester groups (`approval-groups`, default `wgdirector-requesters`) | `ROLE_USER` + `ROLE_REQUESTER`, only when **not** also in a user or admin group | May create tunnels, but each needs admin approval |
| admin groups (`admin-groups`, default `wgdirector-admins`) | `ROLE_USER` + `ROLE_ADMIN` | Manages all tunnels, approves, pins, runs jobs; exempt from quotas and min prefix |

`mayCreate` = in any of the three. `requiresApproval` = in the approval group and in neither of the others. Quotas: `max-tunnels-per-user` (10, 0 = unlimited, admins exempt), `max-pending-per-user` (2, requesters only, counts unapproved tunnels).

## Live authorization (not frozen in the session)

`OidcCurrentUserProvider` resolves `CurrentUser` on every call from the `app_user` row, which the login sync and the membership job keep current:

| Flag | Rule |
|---|---|
| `admin` | session has `ROLE_ADMIN` **and** `app_user.is_admin` |
| `mayCreate` | `admin`, or (session has `ROLE_USER` **and** `app_user.may_create`) |
| `requiresApproval` | not admin, and (session has `ROLE_REQUESTER` **or** row `requires_approval`) |

So the session can never grant more than the DB allows, and a demotion applies immediately rather than when the session ends. No row = no rights. `/admin/**` needs both the session `ROLE_ADMIN` and the live admin flag, and `AdminController` re-checks.

**Absolute session lifetime**: `SessionAgeFilter` invalidates any session whose creation time is older than `wgdirector.security.max-session-age` (default 8h; absolute, not idle). GET requests are redirected to `/` (which re-triggers login and re-reads the groups); anything else gets 401. The servlet idle timeout is also 8h.

## Approval workflow

- A requester's `create` stores the tunnel `approved=false`, `enabled=false`, `disabled_reason=PENDING_APPROVAL` regardless of the "enabled" checkbox; it is never provisioned.
- **Enable is not approve.** `enable()` on an unapproved tunnel fails ("awaiting approval - use Approve") for everyone, admins included. Only `approve()` (admin only) can enable an unapproved tunnel: it marks the approval (`approved_by`, `approved_at`, audit `TUNNEL_APPROVED`), then provisions and enables, persisting approval and outcome in one save. If the router fails, the approval stands, the tunnel stays disabled with `last_error`, and its reason label remains `PENDING_APPROVAL` until enabled. Once approved the owner toggles it like any other tunnel.
- DB backstop: `CHECK (NOT enabled OR approved)`.
- `enable()` re-enable rules by `disabled_reason`:

| Reason | Set by | Who may re-enable |
|---|---|---|
| `USER` | owner disables (or admin disables own tunnel) | owner or admin (needs `mayCreate`) |
| `ADMIN` | an admin disables someone else's tunnel | admin only |
| `PERMISSION_REVOKED` | membership job | admin only |
| `PENDING_APPROVAL` | requester create | nobody via enable; admin via approve |

An owner therefore cannot undo an admin's disable, and cannot bypass a revocation by regaining the group; the UI shows "Disabled by an administrator" / "contact an administrator". An admin re-enabling a revoked tunnel is allowed by the code (the actor's rights are checked, not the owner's); if the owner still lacks the group the next membership check disables it again.

## Immutable remote networks

`remote_cidr`, `router_address`, `router_network` and `client_address` never change after creation: no UI/API path, JPA `updatable=false`, and the PostgreSQL trigger `tr_tunnel_addresses_immutable` as defence in depth against direct SQL. To change a network, delete and recreate the tunnel (which is subject to the address policy again).

## CSRF, CSP and headers

| Item | Value |
|---|---|
| CSRF | Spring defaults, all non-GET requests; forms carry the token; missing token -> 403 |
| CSP | `default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'; object-src 'none'` (no inline script or style) |
| HSTS | `max-age=31536000; includeSubDomains` |
| Other headers | `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `X-Content-Type-Options: nosniff`, `Permissions-Policy: camera=(), microphone=(), geolocation=()` |
| Cookie | `HttpOnly`, `Secure`, `SameSite=Lax` |
| Errors | `server.error.include-stacktrace=never`, `include-message=never`; 404 page for missing or foreign tunnels, 403 page for denied access |

## Client config downloads

wg-quick, networkd (`.netdev`, `.network`) and QR contain the client private key. `TunnelController.downloadable()` allows only the tunnel **owner** who still has `mayCreate`; administrators are refused (the details page shows a note instead). Every successful download is audited as `CONFIG_DOWNLOADED` with the format (`wg-quick`, `networkd.netdev`, `networkd.network`, `qr`). Responses carry `Cache-Control: no-store` and `nosniff`; text files are `attachment` with a fixed `wgdir-<hex>.*` name. The QR image is requested only when the owner opens the QR popup (or asks for `?qr=1` without JavaScript); the clipboard button fetches the same audited download URLs. The page script is a static same-origin file (`/js/app.js`), so the CSP keeps `script-src 'self'` with no inline code, and fonts are self-hosted under `/fonts/`. Tunnels created with the user's own public key have no stored client private key (placeholder in the output).

## Secrets at rest and in logs

Stored in plaintext in PostgreSQL **by requirement**: `tunnel.router_private_key`, `client_private_key` (when generated), `preshared_key`, `app_user.refresh_token`. Also plaintext in configuration/environment: DB credentials, OIDC client secret, and unless a command is used the router password and Authentik token.

Mitigations:

- Protect the database, volume and backups; the compose file publishes Postgres on `127.0.0.1` only.
- Router password and Authentik token can come from `*-command` (`SecretCommand`: `/bin/sh -c`, stdin `/dev/null`, stderr discarded, output capped at 64 KiB, timeout with process-tree kill, non-zero exit or empty output = failure, output never logged; credentials cached 10 min, Authentik token 10 min).
- `WireGuardKeys.KeyPair.toString()` omits the private key; `Credentials.toString()` hides the password.
- Router API debug logs mask `password`, `private-key`, `preshared-key`, `secret` values. The provisioner logs attribute names, not values.
- Scrub messages redact secret attributes (`expected '<redacted>', found '<redacted>'`) and sanitise control characters.
- `last_error` (raw router text) is shown only to admins; users get a generic message with the `WGDIR XXXX` reference.
- Audit details never contain keys. The `AUDIT` logger mirrors each audit row.
- Unknown or foreign tunnel ids return 404 instead of 403 to avoid leaking existence.

## Router TLS requirement

Default `router.tls=true`, `router.tls-verify=true`, port 8729 (API-SSL), hostname verification on. `RouterOsApiClient` refuses to construct (the app fails to start) if either is false unless `router.allow-insecure=true`, because the router password, WireGuard private keys and PSKs would cross the network unprotected. Use `tls-trust-certificate` for a private CA / self-signed certificate. See [operations.md](operations.md).

## Threat model summary

Derived from the two security reviews' findings and the current code.

| Finding | Mitigation in code |
|---|---|
| Session roles frozen at login (demoted user keeps rights) | Live authorization from `app_user` (session is only an upper bound); `/admin/**` needs session role AND live flag; membership job refreshes the flags; absolute `max-session-age` |
| Tunnel networks could collide with router LANs/routes | `addressing.check-router` compares against non-WGDIR `/ip/address` and `/ip/route`; fails closed |
| Revocation left router entries behind when the router was down | `router_cleanup_pending` set on failed removal; retried every membership run; scrub clears it after a confirmed clean router; the DB row is kept as the record |
| Membership check failed open on IdP errors | `membership.max-staleness` (2h): after that, lookup failures are treated as revoked; `revoke-without-refresh-token=true` fails closed for users with no refresh token |
| Plaintext RouterOS API | TLS + verification default; startup refuses insecure settings unless `allow-insecure=true` |
| Concurrent creates bypass quotas/overlap checks | App-wide fair create lock, unique constraints, bounded insert retry |
| Authentik API lookup by username could match the wrong user | Result must match the exact (case-sensitive) username; inactive user or no match = no permission |
| Diagnostics endpoint could DoS the router | Global semaphore (2 concurrent, 6s wait, then "busy"), per-tunnel 10s result cache, 5s ping timeout, stale cache eviction |
| Rollback by recorded ids missed timed-out adds | Rollback and deprovision always by `WGDIR` comment |
| Non-canonical WireGuard keys accepted | `WireGuardKeys.isValidKey`: 44 chars, canonical base64 of 32 bytes (re-encode must match), not all-zero; unique index on `client_public_key` |
| Refreshed `id_token` not fully validated | `NimbusJwtDecoderFactory`: signature (RS256/ES256) against the JWK set, timestamps, issuer (when `issuer-uri` set; WARN otherwise), audience must contain the client id; subject must equal the stored user (also for userinfo) |
| `SecretCommand` hangs, floods or leaks | Timeout + process-tree kill, 64 KiB cap, pipe-held-open detection, stderr discarded, never logged |
| Owner could undo an admin's disable / bypass revocation | `ADMIN` and `PERMISSION_REVOKED` need an admin to re-enable |
| Admin "enable" could skip the approval | `enable` refuses unapproved tunnels; only `approve` enables them; DB check constraint |
| Admins could download users' private keys | Config/QR downloads owner-only, audited, `no-store` |
| Group string split on spaces/other separators | Comma-only split; arrays supported |
| Error leakage (stack traces, router text, owner names) | Generic `RouterOperationException` message, `lastError` admin-only, no stack/message in error pages, address errors omit router details and owners |

## Residual risks

- **Single instance.** Locks are JVM-local; a second instance can race on quotas and overlap validation (see [architecture.md](architecture.md#transactions-and-locking)).
- **Plaintext secrets in the database** (WireGuard private keys, PSKs, refresh tokens) and in configuration. A DB or backup leak exposes every tunnel.
- **Forwarded headers.** `server.forward-headers-strategy=framework` trusts `X-Forwarded-*` from whoever connects. The app must be reachable only through the TLS reverse proxy (compose binds `127.0.0.1:8080`) and the proxy must set/overwrite those headers; otherwise a client could spoof scheme/host, affecting redirect URIs and secure-cookie handling.
- The Authentik API source identifies users by username, not subject.
- The membership job and the scrub can overlap with user actions (the scrub works from one router snapshot and takes no per-tunnel lock); the next run converges.
- An admin can re-enable a tunnel whose owner lost permission; it is disabled again at the next membership check.
