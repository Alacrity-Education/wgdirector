-- Approval workflow for members of the approval group.
ALTER TABLE tunnel ADD COLUMN approved    BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE tunnel ADD COLUMN approved_by VARCHAR(255);
ALTER TABLE tunnel ADD COLUMN approved_at TIMESTAMP WITH TIME ZONE;

-- Remote network / addressing of a tunnel is immutable for everyone (defence in depth:
-- the application never updates these columns either).
CREATE FUNCTION tunnel_addresses_immutable() RETURNS trigger AS $$
BEGIN
    IF NEW.remote_cidr IS DISTINCT FROM OLD.remote_cidr
       OR NEW.router_address IS DISTINCT FROM OLD.router_address
       OR NEW.router_network IS DISTINCT FROM OLD.router_network
       OR NEW.client_address IS DISTINCT FROM OLD.client_address THEN
        RAISE EXCEPTION 'tunnel % addresses are immutable', OLD.hex_id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER tr_tunnel_addresses_immutable
    BEFORE UPDATE ON tunnel
    FOR EACH ROW EXECUTE FUNCTION tunnel_addresses_immutable();
