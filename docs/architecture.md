# Architecture

WGDirector is a single Maven module (Spring Boot 4.1, Java 25) that renders server-side HTML (Thymeleaf), authenticates users with OIDC (Authentik) and provisions WireGuard tunnels on one MikroTik router through the RouterOS binary API. State lives in PostgreSQL (Flyway-managed); tests use H2.

Root package: `ro.alacrity.wgdirector` (path `src/main/java/ro/alacrity/wgdirector`).

## Package map

| Package | Key classes | Responsibility |
|---|---|---|
| `config` | `WgDirectorProperties`, `SecretCommand` | All `wgdirector.*` settings as nested records; runs `/bin/sh -c <cmd>` and returns trimmed stdout (secrets) |
| `domain` | `Tunnel`, `AppUser`, `AuditEvent`, `DisabledReason`, repositories, `AuditService` | JPA entities, repositories, audit writer (`REQUIRES_NEW` transaction) |
| `router` | `RouterClient`, `RouterPaths`, `DesiredEntries`, `RouterException` | Router abstraction, menu paths, the exact desired router state of a tunnel |
| `router.api` | `RouterOsApiClient`, `ApiWireCodec`, `RouterCredentialsProvider` | RouterOS API implementation (see [router-model.md](router-model.md)) |
| `address` | `AddressPolicyService`, `Ipv4Cidr`, `AddressPlan` | Validation and planning of remote networks (see [addressing-policy.md](addressing-policy.md)) |
| `security` | `SecurityConfig`, `GroupMapper`, `GroupsOidcUserService`, `OidcCurrentUserProvider`, `SessionAgeFilter`, `UserSyncService`, `UserSyncAuthenticationSuccessHandler`, `Usernames` | Login, roles, live authorization, CSRF/CSP/headers (see [security-model.md](security-model.md)) |
| `membership` | `MembershipCheckJob`, `OidcRefreshMembershipSource`, `AuthentikApiMembershipSource`, `NimbusJwtDecoderFactory`, `GroupClaims` | Periodic group re-check (see [background-jobs.md](background-jobs.md)) |
| `tunnel` | `DefaultTunnelService`, `MikrotikRouterProvisioner`, `HexIdAllocator`, `ListenPortAllocator`, `WireGuardKeys` | Tunnel lifecycle, locking, router provisioning, key generation |
| `scrub` | `RouterScrubJob`, `RouterScrubService`, `ScrubReport` | Nightly router/DB reconciliation |
| `clientconfig` | `DefaultClientConfigService`, `Cidr` | wg-quick, systemd-networkd, QR output (see [client-config-and-diagnostics.md](client-config-and-diagnostics.md)) |
| `diagnostics` | `RouterDiagnosticsService`, `DiagnosticsResult` | Handshake/counters and router-side ping |
| `web` | `TunnelController`, `AdminController`, `PageController`, `WebAdvice`, `TunnelForm`, `ViewFormat` | MVC controllers; every action is a form POST, redirect, full refresh |
| `admin` | `DefaultAdminActions` | Wires the admin "run now" buttons to the scrub and membership jobs (implements `web.AdminActions`) |

Templates are in `src/main/resources/templates` (`tunnels/{list,new,details}`, `admin`, `error`, `access-denied`, `fragments`); static CSS in `static/css`. No JavaScript.

## Request flow

```mermaid
flowchart LR
    B[Browser] -->|HTTPS via reverse proxy<br/>X-Forwarded-*| F

    subgraph APP[WGDirector JVM - single instance]
      direction LR
      subgraph F[Security filter chain]
        direction TB
        F1[CSRF + headers<br/>CSP, HSTS, XFO] --> F2[SessionAgeFilter<br/>absolute lifetime]
        F2 --> F3[OAuth2 login /<br/>GroupsOidcUserService]
        F3 --> F4[authorizeHttpRequests<br/>/admin/** = session ROLE_ADMIN<br/>AND live DB admin]
      end
      F --> C[Controllers<br/>TunnelController / AdminController]
      C -->|CurrentUser from<br/>OidcCurrentUserProvider<br/>live app_user row| S[TunnelService<br/>DefaultTunnelService]
      S --> AP[AddressPolicyService]
      S --> DB[(PostgreSQL<br/>tunnel, app_user,<br/>audit_event)]
      S --> P[MikrotikRouterProvisioner<br/>DesiredEntries]
      P --> RC[RouterClient<br/>RouterOsApiClient]
      AP -.router conflict check.-> RC
      C --> CC[ClientConfigService]
      C --> D[DiagnosticsService] --> RC
      J1[MembershipCheckJob<br/>30m] --> S
      J1 --> IDP
      J2[RouterScrubJob<br/>03:30] --> RC
      J2 --> DB
    end

    RC -->|RouterOS API-SSL 8729| R[(MikroTik router)]
    F3 <-->|OIDC| IDP[Authentik]
    J1 -->|refresh token / API| IDP
```

Step by step for a browser request:

1. TLS terminates at a reverse proxy; `server.forward-headers-strategy=framework` makes Spring honour `X-Forwarded-*`.
2. The Spring Security filter chain (`SecurityConfig`): CSRF check on every POST, security headers, `SessionAgeFilter` (before `AuthorizationFilter`), OIDC login, URL authorization. Public: `/actuator/health/**`, `/css/**`, `/img/**`, `/favicon.ico`, `/error`. Everything else requires authentication.
3. Controllers (`web`) call `CurrentUserProvider.require()`. `OidcCurrentUserProvider` builds a `CurrentUser` live from the `app_user` row (session authorities can only narrow it).
4. `TunnelService` enforces ownership/role rules (other users' tunnels look nonexistent: `TunnelNotFoundException` -> 404), validates the address, persists, then calls the router.
5. `MikrotikRouterProvisioner` translates a `Tunnel` into `DesiredEntries` and drives `RouterClient`.
6. `RouterOperationException` carries a generic user message; raw router text goes to logs and `Tunnel.lastError` (shown to admins only).

## Data model

Flyway migrations in `src/main/resources/db/migration`; `spring.jpa.hibernate.ddl-auto=validate`.

| Migration | Content |
|---|---|
| `V1__init.sql` | Tables `app_user`, `tunnel`, `audit_event`, indexes, hex-id check constraint |
| `V2__approval_and_immutable_addresses.sql` | `tunnel.approved/approved_by/approved_at`; trigger `tr_tunnel_addresses_immutable` |
| `V3__security_hardening.sql` | `app_user.requires_approval`, `tunnel.router_cleanup_pending`, check `ck_tunnel_enabled_requires_approval`, partial index on pending cleanups |

### `app_user`

| Column | Notes |
|---|---|
| `subject` | OIDC `sub`, unique; the stable identity |
| `username`, `email`, `display_name` | From the ID token (`Usernames.resolve` rejects blank, `system`, control chars and falls back to `sub`) |
| `groups` | Last known groups, newline separated |
| `refresh_token` | Stored in plaintext for the `oidc-refresh` membership source |
| `last_login_at`, `last_membership_check_at` | The latter is the last SUCCESSFUL verification (login or job) |
| `may_create`, `is_admin`, `requires_approval` | Live authorization flags written by login sync and the membership job |

### `tunnel`

| Column | Notes |
|---|---|
| `hex_id` | 4-6 upper-case hex digits, unique, `CHECK (hex_id ~ '^[0-9A-F]{4,6}$')`; identity on the router (`WGDIR <hex>`) |
| `owner_subject`, `owner_username` | Owner |
| `remote_cidr`, `router_address`, `router_network`, `client_address` | Addressing. Immutable (see below) |
| `listen_port`, `interface_name` | Unique; port from `listen-port-min..max`, name `<interface-prefix><hex>` |
| `router_private_key`, `router_public_key`, `client_public_key`, `preshared_key` | `client_public_key` has a unique index |
| `client_private_key` | NULL when the user supplied their own public key |
| `enabled`, `disabled_reason` | `USER`, `ADMIN`, `PENDING_APPROVAL`, `PERMISSION_REVOKED` |
| `approved`, `approved_by`, `approved_at` | Approval workflow. DB check: `NOT enabled OR approved` |
| `pinned` | Admin flag: scrub reports but does not overwrite an enabled pinned tunnel |
| `router_cleanup_pending` | Disabled/deleting in DB but router removal failed; retried (partial index) |
| `last_provisioned_at`, `last_error`, `created_at`, `updated_at` | Bookkeeping; `last_error` max 2000 chars, admin-only display |
| `version` | JPA `@Version` optimistic lock |

### `audit_event`

`at`, `actor` (username or `system`), `action` (<= 64), `tunnel_hex_id`, `details` (<= 4000). Written by `AuditService.record` in its own `REQUIRES_NEW` transaction, so it survives a rollback of the caller, and also logged on the `AUDIT` logger. The admin page shows the latest 200, a tunnel page the latest 50.

### Immutable addresses

The trigger `tr_tunnel_addresses_immutable` (PostgreSQL, `BEFORE UPDATE`) raises `tunnel <hex> addresses are immutable` if `remote_cidr`, `router_address`, `router_network` or `client_address` change. The JPA columns are also `updatable = false`, so the application never writes them. The trigger exists only in the Flyway schema (tests run on H2 with `ddl-auto=create-drop` and no trigger; the CHR e2e test covers it against Postgres).

## Transactions and locking

There is no long-lived transaction. Spring Data repository calls each run in their own short transaction (`open-in-view=false`), so DB state is committed before any router call and never held open across it.

| Mechanism | Scope | Protects |
|---|---|---|
| App-wide create lock (`ReentrantLock(true)`, fair) | Held only around `insertTunnel`: per-user quota counts, pending-approval counts, address overlap validation (including the router check), id/port allocation (port allocation also reads the router's WireGuard interfaces), insert | Create races (quota bypass, overlapping networks, duplicate ids/ports) |
| 64 striped `ReentrantLock`s keyed by `Long.hashCode(tunnelId) mod 64` | enable, disable, delete, approve, pin, `disableBySystem`, create-time provisioning, cleanup retry | Concurrent router-mutating operations on one tunnel |
| `@Version` on `Tunnel` | Row | Lost updates between threads using stale entities |
| Unique constraints | `hex_id`, `listen_port`, `interface_name`, `client_public_key` | Last line of defence; `insertTunnel` retries up to 3 times on `DataIntegrityViolationException` |
| `RouterOsApiClient` connection lock | One persistent connection | Serializes all router traffic |
| `RouterScrubService` `AtomicBoolean` | Scrub run | Only one scrub at a time (a second returns a failed report "scrub already running") |

Notes:

- `approve()` saves the `@Version`ed entity once per loaded instance (approval and enable/failure state in one save), avoiding optimistic-lock errors from saving a detached copy twice.
- Router provisioning on create happens after the create lock is released, under the tunnel's stripe lock.
- `RouterScrubService` and `MembershipCheckJob.runCheck()` do not take the per-tunnel locks for their reads; the membership job changes tunnels only via `TunnelService.disableBySystem`/`retryPendingCleanups`, which do. The scrub works from one router snapshot per run.
- **Single-instance assumption.** All locks are JVM-local. Two application instances against one database/router would race (the unique constraints would still prevent duplicate ids/ports, but not quota or overlap races). A second instance would need a DB-level lock or constraint.

## Technology notes

- Spring Boot 4.1.1 starters: webmvc, thymeleaf, validation, security-oauth2-client, data-jpa, flyway (+ postgresql module), restclient, actuator. ZXing 3.5.3 for QR.
- Actuator exposes only `health` (with liveness/readiness probes).
- Session: 8h server timeout plus the absolute `max-session-age`; cookie `HttpOnly`, `Secure`, `SameSite=Lax`.
