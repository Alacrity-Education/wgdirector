# Testing

`./mvnw test` (surefire includes `**/*Test.java` and `**/*IT.java`). Unit tests run on H2 (profile settings in `src/test/resources/application-test.yml`: Flyway off, `ddl-auto=create-drop`, fake OIDC endpoints, scrub cron `-`). CI runs `./mvnw -B verify`; the CHR tests skip themselves.

## Unit test layout

`src/test/java/ro/alacrity/wgdirector/`:

| Package | Tests | Covers |
|---|---|---|
| `address` | `AddressPolicyServiceTest`, `Ipv4CidrTest` | Layered white/blacklist, reserved ranges, min prefix, overlaps, ptp, plans, startup validation, router conflict checks (using `FakeRouterClient`) |
| `tunnel` | `DefaultTunnelServiceTest`, `MikrotikRouterProvisionerTest`, `WireGuardKeysTest`, `TestSupport` | Lifecycle, approval rules, re-enable rules, cleanup-pending, create serialization across threads, provisioning idempotency/rollback/duplicates, RFC 7748 key vectors, canonical key validation |
| `router.api` | `RouterOsApiClientTest` (against `FakeRouterOsServer`), `ApiWireCodecTest`, `RouterCredentialsProviderTest`, `RouterOsApiClientIT` | Wire codec, traps, `!fatal`, reconnect on print, timeouts, reply caps, secret masking, insecure-config refusal, credential caching |
| `membership` | `MembershipCheckJobTest`, `OidcRefreshMembershipSourceTest`, `AuthentikApiMembershipSourceTest` | Revocation, staleness fail-closed, flags refresh for users without tunnels, orphan owners, cleanup retries, rotated tokens, `invalid_grant`, subject mismatch, comma-only group split, token caching |
| `scrub` | `RouterScrubServiceTest` (+ `RouterScrubServiceAccess`) | In-sync, drift correction, pinned, `correct=false`, missing/duplicate/orphan/leftover entries, normalisation, secret redaction, masked secrets (no `sensitive` policy), bare/unmatched comments, failures |
| `router` | `SecretAttributesTest` | Mask detection; masked private key verified via public key; unverifiable secrets count as matching |
| `diagnostics` | `RouterDiagnosticsServiceTest` | Ping parsing, timeouts, rate limit, semaphore bound/busy, cache eviction |
| `clientconfig` | `DefaultClientConfigServiceTest` | wg-quick golden file, placeholder key, AllowedIPs de-dup, IPv6 endpoint, name sanitising, networkd, QR decodes to the wg-quick text |
| `security` | `SecurityConfigTest`, `OidcCurrentUserProviderTest`, `GroupMapperTest`, `UserSyncServiceTest` | Headers/CSRF/redirects, expired session, live DB roles over session roles, claim parsing, login sync |
| `config` | `SecretCommandTest` | Trimmed output, exit status, size cap, timeout kills process tree |
| `web` | `WebControllersTest`, `WebTestSecurityConfig` | Pages, 404 for foreign tunnels, CSRF, delete confirmation, owner-only audited downloads, QR on request, approve redirects, error visibility |

### `FakeRouterClient`

`src/test/java/.../router/FakeRouterClient.java`: in-memory `RouterClient`. Each menu path is a list of attribute maps with generated `.id`s (`*10`, `*11`, ...); `print` with a query does exact matching; `execute` is answered by handlers registered with `onExecute(command, fn)`. Failure injection: `failOnAdd = "<path>"` makes `add` to that menu throw, `unreachable = true` makes every call throw `RouterException`. Tests inspect or seed state directly through `menu(path)`. Used by the provisioner, tunnel service, scrub, diagnostics and address tests.

`FakeRouterOsServer` (in `router.api`) is a socket-level fake RouterOS used to test the real `RouterOsApiClient` protocol handling.

## CHR QEMU fixture (`dev/chr`)

A MikroTik Cloud Hosted Router 7.25.3 (free licence) in a headless QEMU/KVM VM (1 vCPU, 512 MB) for tests against real RouterOS. Needs `qemu-system-x86_64` with KVM, `curl`, `unzip`, `python3`, and optionally `socat`.

| Forward (127.0.0.1) | Target |
|---|---|
| 18728 | API 8728 |
| 18729 | API-SSL 8729 (no certificate configured) |
| 12222 | SSH 22 |
| 18080 | WebFig |

Credentials: `wgdirector` / `wgdirector-dev` (group `wgdirector`: `read,write,api,test`, no `sensitive`, as in production), `admin` / `wgdirector-dev`.

```sh
cd dev/chr
./start.sh                  # start (idempotent); downloads the image on first run into image/
./provision.sh              # first-boot provisioning over the serial console (idempotent)
python3 -I api_check.py     # optional API smoke test
./stop.sh                   # ACPI shutdown, kill as fallback
./stop.sh --reset           # also delete run/disk-*.img: fresh router next start
```

`provision.sh` sets the admin password, enables the plain API on 8728 and creates/updates the `wgdirector` user. `CHR_VERSION=7.x.y ./start.sh` selects another version. `image/` (pristine) and `run/` (working disk, pidfile, serial and monitor sockets) are git-ignored.

## Running the end-to-end tests

`ChrEndToEndIT` and `RouterOsApiClientIT` run only with `WGDIR_CHR_TEST=1`.

```sh
WGDIRECTOR_DB_PORT=55432 docker compose up -d db     # Postgres published on 127.0.0.1:55432
dev/chr/start.sh && dev/chr/provision.sh
WGDIR_CHR_TEST=1 ./mvnw test -Dtest=ChrEndToEndIT
dev/chr/stop.sh
```

`ChrEndToEndIT` is a full `@SpringBootTest` with `MockMvc`: real PostgreSQL at `127.0.0.1:55432` (Flyway migrations + schema validation), the CHR at `127.0.0.1:18728` (`tls=false`, `allow-insecure=true`), listen ports 53000-53099, blacklist `10.66.0.0/16`, scheduling effectively off, and an in-memory OIDC registration. Users are simulated with `oidcLogin()` and mirrored into `app_user` (live authorization reads the DB). Cleanup deletes tunnels owned by `e2e-*` users after each test.

### What it covers

| Test | Checks |
|---|---|
| `ChrAutoAllocationIT` (2 tests) | Pool `10.12.31.0/24`, /30: blank requests get `.0/30` then `.4/30`, router address `10.12.31.1/30` and peer `allowed-address` on the CHR, client config `Address = 10.12.31.2/30`, freed block reused; a user naming a network gets 422, an admin may |
| `fullLifecycleAgainstRealRouter` | Create via the web UI: DB row, router address `10.77.1.1/24` / client `10.77.1.2/24`; interface, peer (public key, allowed-address, PSK) and ip address exist with the `WGDIR` comment; list/details/config download (`no-store`, Endpoint) and QR render; another user gets 404; diagnostics finishes < 9 s; overlap (`10.77.1.128/25`) and blacklisted (`10.66.3.4`) requests give 422; disable removes all entries and sets reason `USER`, enable restores; after manual drift (changed `mtu`, deleted peer, an orphan `WGDIR FFFFF0`) the scrub corrects the MTU, recreates the peer and removes the orphan, and a second scrub is clean; `disableBySystem(PERMISSION_REVOKED)` removes entries and a user with a stale `ROLE_USER` session cannot re-enable; delete removes the row |
| `singleIpTunnelUsesPointToPointAddress` | `10.77.9.5` -> router `10.255.255.1/32` with `network=10.77.9.5`; scrub finds no divergence |
| `requesterTunnelNeedsAdminApprovalAndAddressesAreImmutable` | Requester tunnel is unapproved, disabled, `PENDING_APPROVAL`, nothing on the router; requester can neither enable nor approve (403); admin approve provisions (`10.77.20.1/29`) and records `approved_by`; owner can then toggle; direct SQL update of `remote_cidr` is rejected by the trigger ("immutable") and JPA never writes the column |

`RouterOsApiClientIT.roundTripAgainstChr` exercises the API client directly against the CHR (print, add, set, remove, `/ping`).

The e2e test uses the real router address check (default `check-router=true`), so the CHR's own addresses (`10.0.2.15/24` on `ether1`) must not collide with the `10.77.x.x` test networks.
