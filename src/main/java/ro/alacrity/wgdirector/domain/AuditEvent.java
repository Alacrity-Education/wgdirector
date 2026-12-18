package ro.alacrity.wgdirector.domain;

import java.time.Instant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/** Append-only audit trail of security-relevant actions. */
@Entity
@Table(name = "audit_event")
public class AuditEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Instant at;

    /** Username or "system". */
    @Column(nullable = false)
    private String actor;

    /** e.g. TUNNEL_CREATED, TUNNEL_ENABLED, TUNNEL_DISABLED, TUNNEL_DELETED, PERMISSION_REVOKED, SCRUB_CORRECTED. */
    @Column(nullable = false, length = 64)
    private String action;

    @Column(name = "tunnel_hex_id", length = 6)
    private String tunnelHexId;

    @Column(length = 4000)
    private String details;

    protected AuditEvent() {
    }

    public AuditEvent(String actor, String action, String tunnelHexId, String details) {
        this.at = Instant.now();
        this.actor = actor;
        this.action = action;
        this.tunnelHexId = tunnelHexId;
        this.details = details;
    }

    public Long getId() { return id; }
    public Instant getAt() { return at; }
    public String getActor() { return actor; }
    public String getAction() { return action; }
    public String getTunnelHexId() { return tunnelHexId; }
    public String getDetails() { return details; }
}
