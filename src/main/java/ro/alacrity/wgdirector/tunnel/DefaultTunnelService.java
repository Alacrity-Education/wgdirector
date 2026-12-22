package ro.alacrity.wgdirector.tunnel;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;

import ro.alacrity.wgdirector.address.AddressPlan;
import ro.alacrity.wgdirector.address.AddressPolicy;
import ro.alacrity.wgdirector.address.AddressRejectedException;
import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.AuditService;
import ro.alacrity.wgdirector.domain.DisabledReason;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.domain.TunnelRepository;
import ro.alacrity.wgdirector.security.CurrentUser;

/**
 * Transaction boundaries: repository calls each run in their own short transaction (Spring Data),
 * so DB changes are committed before any (slow, fallible) router call and never held open across it.
 * Router-mutating operations on one tunnel are serialized with a striped lock.
 */
@Service
public class DefaultTunnelService implements TunnelService {
    private static final Logger log = LoggerFactory.getLogger(DefaultTunnelService.class);
    private static final int CREATE_ATTEMPTS = 3;
    private static final int LOCK_STRIPES = 64;
    private static final int MAX_ERROR_LENGTH = 1900;

    private final TunnelRepository tunnels;
    private final AddressPolicy addressPolicy;
    private final RouterProvisioner provisioner;
    private final AuditService audit;
    private final HexIdAllocator hexIds;
    private final ListenPortAllocator ports;
    private final WgDirectorProperties props;
    /**
     * Serializes tunnel creation for the whole application: quota counts, pending-approval counts,
     * address-overlap validation, id/port/address allocation and the insert form one critical section.
     * This assumes a SINGLE application instance (a second instance would need a DB-level lock/constraint).
     * Router provisioning happens after this lock is released.
     */
    private final ReentrantLock createLock = new ReentrantLock(true);
    private final ReentrantLock[] locks = new ReentrantLock[LOCK_STRIPES];

    public DefaultTunnelService(TunnelRepository tunnels, AddressPolicy addressPolicy, RouterProvisioner provisioner,
                                AuditService audit, HexIdAllocator hexIds, ListenPortAllocator ports,
                                WgDirectorProperties props) {
        this.tunnels = tunnels;
        this.addressPolicy = addressPolicy;
        this.provisioner = provisioner;
        this.audit = audit;
        this.hexIds = hexIds;
        this.ports = ports;
        this.props = props;
        for (int i = 0; i < LOCK_STRIPES; i++) {
            locks[i] = new ReentrantLock();
        }
    }

    // ---- create ----

    @Override
    public Tunnel create(CurrentUser actor, CreateTunnelRequest request) {
        requireMayCreate(actor);
        String clientPublic = request.clientPublicKey() == null ? "" : request.clientPublicKey().trim();
        if (!clientPublic.isEmpty() && !WireGuardKeys.isValidKey(clientPublic)) {
            throw new TunnelOperationException("The client public key is not a valid WireGuard key");
        }

        Tunnel saved;
        createLock.lock();
        try {
            saved = insertTunnel(actor, request, clientPublic);
        } finally {
            createLock.unlock();
        }
        audit.record(actor.username(), "TUNNEL_CREATED", saved.getHexId(),
                "name=" + saved.getName() + " remote=" + saved.getRemoteCidr() + " enabled=" + request.enabled()
                        + (saved.isApproved() ? "" : " pending-approval"));

        if (request.enabled() && saved.isApproved()) {
            Tunnel result = saved;
            return locked(saved.getId(), () -> {
                try {
                    provisioner.provision(result);
                } catch (RuntimeException e) {
                    result.setEnabled(false);
                    throw routerFailure(result, e, "enable-after-create");
                }
                markEnabled(result);
                audit.record(actor.username(), "TUNNEL_ENABLED", result.getHexId(), null);
                return tunnels.save(result);
            });
        }
        return saved;
    }

    /**
     * With automatic assignment, a blank request gets the next free block; only admins may name a network.
     * Without it, the network is required. Must be called with {@link #createLock} held.
     */
    private AddressPlan planAddresses(CurrentUser actor, String requested) {
        String remote = requested == null ? "" : requested.strip();
        if (addressPolicy.autoAllocates()) {
            if (remote.isEmpty()) {
                return addressPolicy.allocate();
            }
            if (!actor.admin()) {
                throw new AddressRejectedException("Addresses are assigned automatically; leave the network empty");
            }
        } else if (remote.isEmpty()) {
            throw new AddressRejectedException("Enter a remote network or a single IP address");
        }
        return addressPolicy.validateAndPlan(remote, null, actor.admin());
    }

    /** Must be called with {@link #createLock} held. */
    private Tunnel insertTunnel(CurrentUser actor, CreateTunnelRequest request, String clientPublic) {
        int max = props.security().maxTunnelsPerUser();
        if (!actor.admin() && max > 0 && tunnels.countByOwnerSubject(actor.subject()) >= max) {
            throw new TunnelOperationException("Tunnel limit reached (maximum " + max + " tunnels per user)");
        }
        if (actor.requiresApproval() && !actor.admin()) {
            int maxPending = props.security().maxPendingPerUser();
            if (tunnels.countByOwnerSubjectAndApprovedFalse(actor.subject()) >= maxPending) {
                throw new TunnelOperationException(
                        "Too many tunnels awaiting approval (maximum " + maxPending + "); wait for an administrator to review them");
            }
        }
        AddressPlan plan = planAddresses(actor, request.remote());

        for (int attempt = 1; ; attempt++) {
            Tunnel t = build(actor, request, plan, clientPublic);
            try {
                return tunnels.saveAndFlush(t);
            } catch (DataIntegrityViolationException e) {
                if (attempt >= CREATE_ATTEMPTS) {
                    throw new TunnelOperationException("Could not allocate a unique tunnel id/port or address, please try again", e);
                }
                log.warn("Tunnel insert collided (attempt {}), retrying", attempt);
            }
        }
    }

    private Tunnel build(CurrentUser actor, CreateTunnelRequest request, AddressPlan plan, String clientPublic) {
        Instant now = Instant.now();
        Tunnel t = new Tunnel();
        String hexId = hexIds.allocate();
        t.setHexId(hexId);
        t.setName(request.name().trim());
        t.setOwnerSubject(actor.subject());
        t.setOwnerUsername(actor.username());
        t.setRemoteCidr(plan.remoteCidr());
        t.setRouterAddress(plan.routerAddress());
        t.setRouterNetwork(plan.routerNetwork());
        t.setClientAddress(plan.clientAddress());
        t.setListenPort(ports.allocate());
        t.setInterfaceName(props.router().interfacePrefix() + hexId);
        WireGuardKeys.KeyPair router = WireGuardKeys.generateKeyPair();
        t.setRouterPrivateKey(router.privateKey());
        t.setRouterPublicKey(router.publicKey());
        if (clientPublic.isEmpty()) {
            WireGuardKeys.KeyPair client = WireGuardKeys.generateKeyPair();
            t.setClientPrivateKey(client.privateKey());
            t.setClientPublicKey(client.publicKey());
        } else {
            t.setClientPublicKey(clientPublic);
        }
        if (request.usePresharedKey()) {
            t.setPresharedKey(WireGuardKeys.generatePresharedKey());
        }
        t.setEnabled(false);
        boolean needsApproval = actor.requiresApproval() && !actor.admin();
        t.setApproved(!needsApproval);
        if (needsApproval) {
            t.setDisabledReason(DisabledReason.PENDING_APPROVAL);
        } else {
            t.setApprovedBy(actor.username());
            t.setApprovedAt(now);
        }
        t.setCreatedAt(now);
        t.setUpdatedAt(now);
        return t;
    }

    // ---- reads ----

    @Override
    public List<Tunnel> listOwn(CurrentUser actor) {
        return tunnels.findByOwnerSubjectOrderByCreatedAtDesc(actor.subject());
    }

    @Override
    public List<Tunnel> listAll(CurrentUser actor) {
        if (!actor.admin()) {
            throw new AccessDeniedException("Administrator access required");
        }
        return tunnels.findAllByOrderByCreatedAtDesc();
    }

    @Override
    public Tunnel get(CurrentUser actor, long tunnelId) {
        return load(actor, tunnelId);
    }

    // ---- enable / disable / delete ----

    @Override
    public Tunnel enable(CurrentUser actor, long tunnelId) {
        requireMayCreate(actor);
        return locked(tunnelId, () -> {
            Tunnel t = load(actor, tunnelId);
            if (t.isEnabled()) {
                return t;
            }
            // approve() is the only path that can enable an unapproved tunnel, for everyone.
            if (!t.isApproved()) {
                throw new TunnelOperationException("This tunnel is awaiting approval \u2014 use Approve");
            }
            DisabledReason reason = t.getDisabledReason();
            if ((reason == DisabledReason.ADMIN || reason == DisabledReason.PERMISSION_REVOKED) && !actor.admin()) {
                throw new AccessDeniedException(reason == DisabledReason.ADMIN
                        ? "This tunnel was disabled by an administrator; only an administrator can re-enable it"
                        : "This tunnel was disabled because permission was revoked; only an administrator can re-enable it");
            }
            provisionAndMarkEnabled(actor, t);
            return t;
        });
    }

    /** Provisions (caller holds the tunnel lock) and persists the enabled state; on failure stays disabled with lastError. */
    private void provisionAndMarkEnabled(CurrentUser actor, Tunnel t) {
        try {
            provisioner.provision(t);
        } catch (RuntimeException e) {
            throw routerFailure(t, e, "enable");
        }
        markEnabled(t);
        tunnels.save(t);
        audit.record(actor.username(), "TUNNEL_ENABLED", t.getHexId(), null);
    }

    @Override
    public Tunnel disable(CurrentUser actor, long tunnelId) {
        return locked(tunnelId, () -> {
            Tunnel t = load(actor, tunnelId);
            if (!t.isEnabled()) {
                return t;
            }
            try {
                provisioner.deprovision(t);
            } catch (RuntimeException e) {
                throw routerFailure(t, e, "disable");
            }
            boolean byAdmin = actor.admin() && !actor.subject().equals(t.getOwnerSubject());
            markDisabled(t, byAdmin ? DisabledReason.ADMIN : DisabledReason.USER);
            t.setRouterCleanupPending(false);
            Tunnel saved = tunnels.save(t);
            audit.record(actor.username(), "TUNNEL_DISABLED", t.getHexId(), "reason=" + t.getDisabledReason());
            return saved;
        });
    }

    @Override
    public void delete(CurrentUser actor, long tunnelId) {
        locked(tunnelId, () -> {
            Tunnel t = load(actor, tunnelId);
            // Always run the (idempotent, comment-based) removal, even for disabled tunnels: once the row is
            // gone nothing ties stray "WGDIR <hex>" entries to a tunnel any more, and its listen port is reused.
            {
                try {
                    provisioner.deprovision(t);
                } catch (RuntimeException e) {
                    // Keep the row: it is the only record of what is left on the router. The retry job cleans up.
                    if (t.isEnabled()) {
                        markDisabled(t, t.getOwnerSubject().equals(actor.subject()) ? DisabledReason.USER : DisabledReason.ADMIN);
                    }
                    t.setRouterCleanupPending(true);
                    audit.record(actor.username(), "TUNNEL_DELETE_FAILED", t.getHexId(), "routerCleanupPending=true");
                    throw routerFailure(t, e, "delete");
                }
            }
            tunnels.delete(t);
            audit.record(actor.username(), "TUNNEL_DELETED", t.getHexId(), "name=" + t.getName());
            return null;
        });
    }

    @Override
    public Tunnel setPinned(CurrentUser actor, long tunnelId, boolean pinned) {
        if (!actor.admin()) {
            throw new AccessDeniedException("Administrator access required");
        }
        return locked(tunnelId, () -> {
            Tunnel t = load(actor, tunnelId);
            t.setPinned(pinned);
            t.setUpdatedAt(Instant.now());
            Tunnel saved = tunnels.save(t);
            audit.record(actor.username(), pinned ? "TUNNEL_PINNED" : "TUNNEL_UNPINNED", t.getHexId(), null);
            return saved;
        });
    }

    @Override
    public void disableBySystem(long tunnelId, DisabledReason reason, String details) {
        locked(tunnelId, () -> {
            Tunnel t = tunnels.findById(tunnelId).orElse(null);
            if (t == null || !t.isEnabled()) {
                return null;
            }
            String error = null;
            try {
                provisioner.deprovision(t);
            } catch (RuntimeException e) {
                // The tunnel must end up disabled anyway; remember that the router still needs cleaning.
                error = truncate(detailOf(e));
                log.error("Router cleanup failed while disabling tunnel {} ({}): {}", t.getHexId(), reason, detailOf(e));
                t.setRouterCleanupPending(true);
            }
            markDisabled(t, reason);
            t.setLastError(error);
            tunnels.save(t);
            String action = reason == DisabledReason.PERMISSION_REVOKED ? "PERMISSION_REVOKED" : "TUNNEL_DISABLED";
            audit.record("system", action, t.getHexId(),
                    (details == null ? "" : details + " ") + "reason=" + reason + (error != null ? " routerCleanupFailed=true" : ""));
            return null;
        });
    }

    @Override
    public Tunnel approve(CurrentUser actor, long tunnelId) {
        if (!actor.admin()) {
            throw new AccessDeniedException("Only administrators can approve tunnels");
        }
        return locked(tunnelId, () -> {
            Tunnel t = load(actor, tunnelId);
            if (t.isApproved()) {
                throw new TunnelOperationException("Tunnel is already approved");
            }
            // The approval is persisted together with the outcome: on success by provisionAndMarkEnabled,
            // on router failure by routerFailure() (the approval stands, the tunnel stays disabled with
            // lastError). Only ONE save per loaded instance: Tunnel has @Version and save() returns a new
            // copy, so saving the same detached instance twice would fail with an optimistic-lock error.
            markApproved(t, actor);
            t.setUpdatedAt(Instant.now());
            provisionAndMarkEnabled(actor, t);
            return t;
        });
    }

    @Override
    public int retryPendingCleanups() {
        int cleaned = 0;
        for (Tunnel candidate : tunnels.findByRouterCleanupPendingTrue()) {
            Long id = candidate.getId();
            try {
                boolean done = locked(id, () -> {
                    Tunnel t = tunnels.findById(id).orElse(null);
                    if (t == null || !t.isRouterCleanupPending() || t.isEnabled()) {
                        return false;
                    }
                    try {
                        provisioner.deprovision(t);
                    } catch (RuntimeException e) {
                        log.error("Router cleanup retry failed for {}: {}", t.getHexId(), detailOf(e));
                        return false;
                    }
                    t.setRouterCleanupPending(false);
                    t.setLastError(null);
                    t.setUpdatedAt(Instant.now());
                    tunnels.save(t);
                    audit.record("system", "ROUTER_CLEANUP", t.getHexId(), null);
                    return true;
                });
                if (done) {
                    cleaned++;
                }
            } catch (RuntimeException e) {
                log.error("Router cleanup retry crashed for tunnel {}: {}", id, e.toString());
            }
        }
        return cleaned;
    }

    // ---- helpers ----

    private void markApproved(Tunnel t, CurrentUser actor) {
        t.setApproved(true);
        t.setApprovedBy(actor.username());
        t.setApprovedAt(Instant.now());
        audit.record(actor.username(), "TUNNEL_APPROVED", t.getHexId(), "owner=" + t.getOwnerUsername());
    }

    private void requireMayCreate(CurrentUser actor) {
        if (!actor.mayCreate() && !actor.admin()) {
            throw new AccessDeniedException("You are not allowed to create or enable tunnels");
        }
    }

    /** Admins see everything; others only their own (other users' tunnels look nonexistent). */
    private Tunnel load(CurrentUser actor, long tunnelId) {
        Tunnel t = tunnels.findById(tunnelId).orElseThrow(() -> new TunnelNotFoundException(tunnelId));
        if (!actor.admin() && !actor.subject().equals(t.getOwnerSubject())) {
            throw new TunnelNotFoundException(tunnelId);
        }
        return t;
    }

    private void markEnabled(Tunnel t) {
        Instant now = Instant.now();
        t.setEnabled(true);
        t.setDisabledReason(null);
        t.setLastProvisionedAt(now);
        t.setLastError(null);
        t.setRouterCleanupPending(false);
        t.setUpdatedAt(now);
    }

    private void markDisabled(Tunnel t, DisabledReason reason) {
        t.setEnabled(false);
        t.setDisabledReason(reason);
        t.setUpdatedAt(Instant.now());
    }

    private <T> T locked(Long tunnelId, Supplier<T> action) {
        ReentrantLock lock = locks[Math.floorMod(Long.hashCode(tunnelId), LOCK_STRIPES)];
        lock.lock();
        try {
            return action.get();
        } finally {
            lock.unlock();
        }
    }

    private static String detailOf(RuntimeException e) {
        return e instanceof RouterOperationException r ? r.getDetail() : e.getMessage();
    }

    /**
     * Records the raw failure text in lastError (admin-only display) and the log, persists the tunnel and
     * returns a generic, user-safe exception (never containing router/IO text) for the caller to throw.
     */
    private TunnelOperationException routerFailure(Tunnel t, RuntimeException e, String operation) {
        String detail = detailOf(e);
        log.error("Router operation '{}' failed for {}: {}", operation, t.routerComment(), detail);
        t.setLastError(truncate(detail));
        t.setUpdatedAt(Instant.now());
        tunnels.save(t);
        return e instanceof RouterOperationException r ? r : new RouterOperationException(t.routerComment(), detail, e);
    }

    private static String truncate(String s) {
        if (s == null) {
            return "unknown error";
        }
        return s.length() > MAX_ERROR_LENGTH ? s.substring(0, MAX_ERROR_LENGTH) : s;
    }
}
