# Background jobs

Two scheduled jobs plus two admin "run now" buttons. Both jobs run inside the application JVM (single instance assumed).

| Job | Class | Schedule | Purpose |
|---|---|---|---|
| Membership re-check | `membership.MembershipCheckJob` | `@Scheduled` fixed delay `wgdirector.membership.check-interval` (30m), first run 2 minutes after start | Keep `app_user` flags current, disable tunnels of users who lost permission, retry router cleanups |
| Router scrub | `scrub.RouterScrubJob` -> `RouterScrubService` | cron `wgdirector.scrub.cron` (`0 30 3 * * *`, JVM time zone); `-` disables it | Reconcile router entries with the database |

## Membership re-check

### Sources (`wgdirector.membership.source`)

| Source | Bean condition | How it works |
|---|---|---|
| `oidc-refresh` (default) | `source=oidc-refresh` or unset | Redeems the refresh token stored at login at the provider's token endpoint (client auth method from the registration: basic, post or none). Verifies the returned ID token (signature, timestamps, issuer, audience contains client id, subject equals the stored subject) and reads the groups claim; if the ID token has no groups claim, calls userinfo with the new access token (its `sub` must match). A rotated refresh token is saved back |
| `authentik-api` | `source=authentik-api`; requires `membership.authentik.base-url` (else startup fails) | `GET <base-url>/api/v3/core/users/?username=<username>` with `Authorization: Bearer <token>`. Token from `authentik.token`, else `authentik.token-command` (cached 10 min, dropped after a failed call). Requires an exact, case-sensitive username match and `is_active=true`; groups from `groups_obj[].name`. The token's user needs read access to users and groups |

Result mapping (both sources return `Optional<Set<String>>`):

| Outcome | Meaning |
|---|---|
| groups returned | Verified |
| `Optional.empty()` | No permission: `invalid_grant` (HTTP 400) on refresh, user missing, inactive, or no refresh token while `revoke-without-refresh-token=true` |
| `MembershipLookupException` | Transient failure: IdP unreachable, HTTP error, bad ID token or subject mismatch, missing token command output, or no refresh token while `revoke-without-refresh-token=false` |

### Run (`runCheck`)

1. For **every** `app_user` (not only owners of tunnels; the flags drive live authorization): look up groups.
   - Verified: recompute `is_admin`, `may_create`, `requires_approval` from the groups (same rules as login), store `groups` (when returned) and `last_membership_check_at=now`.
   - If the user may no longer create (`mayCreate=false`; also when the result is empty): every enabled tunnel of the user is disabled through `TunnelService.disableBySystem(..., PERMISSION_REVOKED, ...)` (router entries removed, reason recorded, audit `PERMISSION_REVOKED` by `system`).
2. Owners of enabled tunnels with **no** `app_user` row are disabled as "unknown owner".
3. `TunnelService.retryPendingCleanups()`: for tunnels with `router_cleanup_pending`, retry the router removal; on success clear the flag and `last_error` and audit `ROUTER_CLEANUP`.
4. Returns `Summary(checked, revoked, errors, cleanupsRetried)`; the scheduled run logs `Membership check finished: checked={} revoked={} errors={} cleanups={}`.

### Fail-closed staleness

When a lookup throws (transient failure), the user's state is kept as long as the last successful verification (`last_membership_check_at`, also set by login) is newer than `membership.max-staleness` (default `2h`); WARN `Membership lookup failed for user ... keeping state`. Once it is older, or was never set, the user is treated as revoked: `may_create=false`, `is_admin=false`, enabled tunnels disabled with reason "membership could not be verified for > 2h", ERROR `Membership of user {} could not be verified for > {} ...`. A failed lookup never refreshes `last_membership_check_at`.

With the default `max-staleness=2h` and a 30 minute interval, roughly four consecutive failures are tolerated.

### `revoke-without-refresh-token` (oidc-refresh only)

A user whose `refresh_token` is empty (e.g. `offline_access` not granted) cannot be verified. WARN once per user: `User {} has no refresh token stored (is offline_access scope granted?); cannot re-check membership`.

| Value | Behaviour |
|---|---|
| `true` (default) | Treated as lost permission: flags cleared, tunnels disabled at the next run |
| `false` | Counted as a lookup error ("skip"): state is kept only until `max-staleness` passes since the last login, then the fail-closed rule above applies |

### Never re-enables

The job only disables. A user who regains the group gets the flags back at the next run or login, but tunnels disabled with `PERMISSION_REVOKED` stay disabled until an **admin** enables them (see [security-model.md](security-model.md#approval-workflow)).

## Router scrub

`RouterScrubService.scrub()` never throws; it returns a `ScrubReport` (`failed`, per-finding `Action`: `CORRECTED`, `DIVERGED`, `ORPHAN_REMOVED`, `IGNORED`, `FAILED`). Only one scrub runs at a time (`AtomicBoolean`).

### What counts as managed

Entries in `/interface/wireguard`, `/interface/wireguard/peers`, `/ip/address` whose comment matches `^WGDIR(?: ([0-9A-F]{4,6}))?$` with an id. Entries without a comment or with a comment not starting with `WGDIR` are invisible to the scrub. A comment that starts with `WGDIR` but does not match, or is the bare `WGDIR`, is reported as `IGNORED` and left alone.

### Algorithm

1. Print all three menus once and group managed entries by hex id. Router unreadable -> failed report, nothing changed.
2. For each DB tunnel:
   - **Enabled**: compare each menu with `DesiredEntries`. Missing entry -> add it. Duplicates -> remove extras. Attribute differences or `disabled=true` -> `set` only the differing attributes.
   - **Disabled**: any entry still carrying its id is a leftover and is removed (ip, peer, interface order). If this succeeded fully and the tunnel had `router_cleanup_pending`, the flag is cleared.
3. **Orphans**: ids on the router that no DB tunnel owns are removed from all menus.

### Divergence normalisation (not counted as a difference)

| Key | Normalisation |
|---|---|
| any | values trimmed; keys the router did not return are skipped (so secrets the router omits never diverge) |
| `disabled` | `true`/`yes` (any case) = true |
| `allowed-address` | split on `,`, trimmed, compared as a sorted set (order irrelevant) |
| `listen-port`, `mtu` | compared numerically |

A present-but-different secret (`private-key`, `preshared-key`, e.g. an empty value when one is desired) is a divergence, reported as `expected '<redacted>', found '<redacted>'`. Secrets are compared as far as the router shows them. Without the `sensitive` policy (the recommended setup) RouterOS prints them as `*****`: a masked `private-key` is verified through the interface's `public-key`, which the router derives from it; a masked `preshared-key` cannot be verified and is skipped. With `sensitive`, both are compared in clear.

### Correct mode (`wgdirector.scrub.correct`, default `true`)

| Setting | Behaviour |
|---|---|
| `true` | Missing recreated, duplicates removed, differences restored, leftovers/orphans removed. Audit `SCRUB_CORRECTED` / `SCRUB_ORPHAN_REMOVED` (actor `system`) |
| `false` | Everything is only logged at WARN and reported as `DIVERGED` (audit `SCRUB_DIVERGED`); nothing is changed, `router_cleanup_pending` is not cleared |

### Pinned semantics

`tunnel.pinned` is an admin flag (admin page Pin/Unpin; audit `TUNNEL_PINNED`/`TUNNEL_UNPINNED`). For an **enabled** pinned tunnel the scrub behaves as if `correct=false`: divergence, missing entries and duplicates are reported (`DIVERGED`) but not touched. Pinning does **not** protect a disabled tunnel (its leftovers are removed) or orphans.

### Exact log messages

Logger `ro.alacrity.wgdirector.scrub`. `{...}` are values.

| Level | Message |
|---|---|
| WARN | `entry WGDIR {hex} {menu} is missing` (finding: `... - recreated` or `... and is not recreated`) |
| WARN | `duplicate entry WGDIR {hex} in {menu} ({id})` (finding: `... - removed` / `... and is not removed`) |
| WARN | `entry WGDIR {hex} has been manually modified ({key}: expected '{x}', found '{y}', ...) - corrected` or `... and is not overwritten` |
| WARN | `leftover entry WGDIR {hex} in {menu} ({id}) belongs to a disabled tunnel - removing` / `- not removed` |
| WARN | `orphaned entry WGDIR {hex} in {menu} ({id}) - removing` / `- not removed` |
| WARN | `unrecognised WGDIR comment '{comment}' in {menu} (left alone)` |
| WARN | `entry with bare WGDIR comment in {menu} cannot be attributed to a tunnel (left alone)` |
| WARN | `Router scrub already running; skipping` |
| INFO | `Router cleanup of disabled tunnel WGDIR {hex} confirmed by scrub` |
| INFO | `Router scrub finished: {n} tunnels checked, {n} corrected, {n} diverged, {n} orphans removed, {n} ignored, {n} failed` |
| ERROR | `Router scrub aborted: router unreachable or unreadable: {error}` |
| ERROR | `Router scrub: {message} (tunnel {hex})` for a failed correction (message ends `... FAILED: {error}`) |
| ERROR | `Router scrub failed: {error}` / `Router scrub crashed: {error}` (job wrapper) |
| ERROR | `Could not record audit event {action} for {hex}: {error}` |

One failing correction does not abort the rest of the run.

## Admin "run now" buttons

On `/admin` (only shown when the `AdminActions` bean exists; `DefaultAdminActions` provides it):

| Endpoint | Action | Audit | Result text |
|---|---|---|---|
| `POST /admin/scrub` | `RouterScrubService.scrub()` | `SCRUB_TRIGGERED` | `Scrub finished: N tunnels checked, N corrected, N diverged (not overwritten), N removed, N ignored, N failed.` or `Scrub failed: {message}` |
| `POST /admin/membership-check` | `MembershipCheckJob.runCheck()` | `MEMBERSHIP_CHECK_TRIGGERED` | `Membership check finished: N users checked, N lost permission, N lookup errors.` |

Both require the live admin flag and CSRF. The membership run has no re-entrancy guard, so a manual run can overlap the scheduled one; they converge because changes go through the per-tunnel locks.
