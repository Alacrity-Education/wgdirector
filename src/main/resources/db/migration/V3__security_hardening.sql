ALTER TABLE app_user ADD COLUMN requires_approval BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE tunnel ADD COLUMN router_cleanup_pending BOOLEAN NOT NULL DEFAULT FALSE;
-- An unapproved tunnel can never be enabled.
ALTER TABLE tunnel ADD CONSTRAINT ck_tunnel_enabled_requires_approval CHECK (NOT enabled OR approved);
CREATE INDEX ix_tunnel_cleanup_pending ON tunnel (router_cleanup_pending) WHERE router_cleanup_pending;
