package ro.alacrity.wgdirector.domain;

import java.time.Instant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;

/**
 * One WireGuard tunnel = on the router: one /interface/wireguard, one /interface/wireguard/peers
 * entry and one /ip/address, all carrying the comment {@code "WGDIR " + hexId}.
 * A disabled tunnel has no router entries but keeps its addresses, port and keys reserved.
 */
@Entity
@Table(name = "tunnel")
public class Tunnel {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** 4-6 upper-case hex digits, unique; used in comment "WGDIR XXXX" and interface name. */
    @Column(name = "hex_id", nullable = false, unique = true, length = 6)
    private String hexId;

    @Column(nullable = false, length = 64)
    private String name;

    @Column(name = "owner_subject", nullable = false)
    private String ownerSubject;

    @Column(name = "owner_username", nullable = false)
    private String ownerUsername;

    /** Canonical CIDR requested by the user, e.g. 10.20.30.0/24 or 10.20.30.5/32. */
    @Column(name = "remote_cidr", nullable = false, updatable = false, length = 43)
    private String remoteCidr;

    /** Value of /ip/address "address" on the router, e.g. 10.20.30.1/24 or 10.255.255.1/32. */
    @Column(name = "router_address", nullable = false, updatable = false, length = 43)
    private String routerAddress;

    /** Value of /ip/address "network" for point-to-point (/32) tunnels, else null. */
    @Column(name = "router_network", updatable = false, length = 43)
    private String routerNetwork;

    /** Address put in the client config [Interface] Address, e.g. 10.20.30.2/24 or 10.20.30.5/32. */
    @Column(name = "client_address", nullable = false, updatable = false, length = 43)
    private String clientAddress;

    @Column(name = "listen_port", nullable = false, unique = true)
    private int listenPort;

    @Column(name = "interface_name", nullable = false, unique = true, length = 64)
    private String interfaceName;

    @Column(name = "router_private_key", nullable = false, length = 64)
    private String routerPrivateKey;

    @Column(name = "router_public_key", nullable = false, length = 64)
    private String routerPublicKey;

    /** Null when the user supplied their own public key. */
    @Column(name = "client_private_key", length = 64)
    private String clientPrivateKey;

    @Column(name = "client_public_key", nullable = false, length = 64)
    private String clientPublicKey;

    @Column(name = "preshared_key", length = 64)
    private String presharedKey;

    @Column(nullable = false)
    private boolean enabled;

    @Enumerated(EnumType.STRING)
    @Column(name = "disabled_reason", length = 32)
    private DisabledReason disabledReason;

    /**
     * False while a tunnel created by an approval-group member waits for an admin. Unapproved
     * tunnels can never be enabled by their owner. Once approved it stays approved.
     */
    @Column(nullable = false)
    private boolean approved = true;

    @Column(name = "approved_by")
    private String approvedBy;

    @Column(name = "approved_at")
    private Instant approvedAt;

    /** Admin flag: the nightly scrub reports divergence but never overwrites this tunnel's entries. */
    @Column(nullable = false)
    private boolean pinned;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Column(name = "last_provisioned_at")
    private Instant lastProvisionedAt;

    /** Disabled in the DB but router removal failed; retried by the membership job and the scrub. */
    @Column(name = "router_cleanup_pending", nullable = false)
    private boolean routerCleanupPending;

    @Column(name = "last_error", length = 2000)
    private String lastError;

    @Version
    private long version;

    public String routerComment() {
        return "WGDIR " + hexId;
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getHexId() { return hexId; }
    public void setHexId(String hexId) { this.hexId = hexId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getOwnerSubject() { return ownerSubject; }
    public void setOwnerSubject(String ownerSubject) { this.ownerSubject = ownerSubject; }
    public String getOwnerUsername() { return ownerUsername; }
    public void setOwnerUsername(String ownerUsername) { this.ownerUsername = ownerUsername; }
    public String getRemoteCidr() { return remoteCidr; }
    public void setRemoteCidr(String remoteCidr) { this.remoteCidr = remoteCidr; }
    public String getRouterAddress() { return routerAddress; }
    public void setRouterAddress(String routerAddress) { this.routerAddress = routerAddress; }
    public String getRouterNetwork() { return routerNetwork; }
    public void setRouterNetwork(String routerNetwork) { this.routerNetwork = routerNetwork; }
    public String getClientAddress() { return clientAddress; }
    public void setClientAddress(String clientAddress) { this.clientAddress = clientAddress; }
    public int getListenPort() { return listenPort; }
    public void setListenPort(int listenPort) { this.listenPort = listenPort; }
    public String getInterfaceName() { return interfaceName; }
    public void setInterfaceName(String interfaceName) { this.interfaceName = interfaceName; }
    public String getRouterPrivateKey() { return routerPrivateKey; }
    public void setRouterPrivateKey(String routerPrivateKey) { this.routerPrivateKey = routerPrivateKey; }
    public String getRouterPublicKey() { return routerPublicKey; }
    public void setRouterPublicKey(String routerPublicKey) { this.routerPublicKey = routerPublicKey; }
    public String getClientPrivateKey() { return clientPrivateKey; }
    public void setClientPrivateKey(String clientPrivateKey) { this.clientPrivateKey = clientPrivateKey; }
    public String getClientPublicKey() { return clientPublicKey; }
    public void setClientPublicKey(String clientPublicKey) { this.clientPublicKey = clientPublicKey; }
    public String getPresharedKey() { return presharedKey; }
    public void setPresharedKey(String presharedKey) { this.presharedKey = presharedKey; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public DisabledReason getDisabledReason() { return disabledReason; }
    public void setDisabledReason(DisabledReason disabledReason) { this.disabledReason = disabledReason; }
    public boolean isApproved() { return approved; }
    public void setApproved(boolean approved) { this.approved = approved; }
    public String getApprovedBy() { return approvedBy; }
    public void setApprovedBy(String approvedBy) { this.approvedBy = approvedBy; }
    public Instant getApprovedAt() { return approvedAt; }
    public void setApprovedAt(Instant approvedAt) { this.approvedAt = approvedAt; }
    public boolean isPinned() { return pinned; }
    public void setPinned(boolean pinned) { this.pinned = pinned; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public Instant getLastProvisionedAt() { return lastProvisionedAt; }
    public void setLastProvisionedAt(Instant lastProvisionedAt) { this.lastProvisionedAt = lastProvisionedAt; }
    public boolean isRouterCleanupPending() { return routerCleanupPending; }
    public void setRouterCleanupPending(boolean routerCleanupPending) { this.routerCleanupPending = routerCleanupPending; }
    public String getLastError() { return lastError; }
    public void setLastError(String lastError) { this.lastError = lastError; }
    public long getVersion() { return version; }
}
