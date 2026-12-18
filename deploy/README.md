# Deploying WGDirector

This folder is a ready-to-copy Docker Compose template for a production host: the published image
`ghcr.io/alacrity-education/wgdirector` plus a private PostgreSQL.

## What you get

| Service | Image | Exposed | Notes |
|---|---|---|---|
| `db` | `postgres:17-alpine` | nowhere | Lives only on an `internal` network with no outside access. Data in the `db-data` volume. |
| `app` | `ghcr.io/alacrity-education/wgdirector:<version>` | `127.0.0.1:8080` | Read-only root filesystem, tmpfs `/tmp`, all capabilities dropped, `no-new-privileges`, 768 MB memory cap, rotated JSON logs. |

The app joins two networks: `internal` (to reach the database) and `egress` (to reach Authentik and the MikroTik router).

## Steps

1. Copy this folder to the host, then `cp .env.example .env` and fill in every REQUIRED value.
   `docker compose` refuses to start while any required value is missing.
2. In Authentik, create an OAuth2/OIDC provider with redirect URI
   `https://<your-host>/login/oauth2/code/authentik`. Grant the `groups` claim and, for the default
   membership source, the `offline_access` scope.
3. On the router, enable `api-ssl` with a certificate and create an API user with policies
   `read,write,api,test`. If the certificate is self-signed, mount it (see the commented `volumes:` in
   `compose.yaml`) and set `WGDIRECTOR_ROUTER_TLS_TRUST_CERTIFICATE`.
4. Allow UDP on the WireGuard listen-port range (default 51820 to 52819) on the router's WAN.
5. Start it:
   ```sh
   docker compose up -d
   docker compose logs -f app
   ```
6. Put a TLS-terminating reverse proxy in front of `127.0.0.1:8080`. It must **overwrite**
   `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-For`: the app trusts them to build OIDC
   redirect URLs.

Example Caddyfile:

```
wgdirector.example.org {
    reverse_proxy 127.0.0.1:8080
}
```

## Upgrading

Set `WGDIRECTOR_VERSION` in `.env` to the new release, then run `docker compose pull && docker compose up -d`.
Database migrations (Flyway) run automatically at startup. Back up first:

```sh
docker compose exec db pg_dump -U wgdirector wgdirector > wgdirector-$(date +%F).sql
```

> The database holds WireGuard private keys, preshared keys and OIDC refresh tokens in plain text,
> so treat the volume and every backup as secrets.

The full configuration reference is in [`docs/operations.md`](../docs/operations.md).
