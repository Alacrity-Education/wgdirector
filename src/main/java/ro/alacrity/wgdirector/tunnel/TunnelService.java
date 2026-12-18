package ro.alacrity.wgdirector.tunnel;

import java.util.List;

import ro.alacrity.wgdirector.domain.DisabledReason;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.security.CurrentUser;

/**
 * Tunnel lifecycle. All methods enforce authorization: a user may only see/modify their own
 * tunnels and must have {@code mayCreate}; admins may act on all tunnels.
 * Unauthorized access throws AccessDeniedException; unknown ids throw TunnelNotFoundException
 * (also used instead of AccessDenied for other users' tunnels, to avoid leaking existence).
 */
public interface TunnelService {

    /**
     * Validates the address, allocates hex id / port / keys, saves, and (enabled=true) provisions on the router.
     * For actors with {@code requiresApproval} the tunnel is saved unapproved and disabled
     * (PENDING_APPROVAL) regardless of {@code enabled}; an admin must approve it.
     */
    Tunnel create(CurrentUser actor, CreateTunnelRequest request);

    List<Tunnel> listOwn(CurrentUser actor);

    /** Admin only. */
    List<Tunnel> listAll(CurrentUser actor);

    Tunnel get(CurrentUser actor, long tunnelId);

    /**
     * Enable: runs the creation flow on the router. Unapproved tunnels are never enabled here (use
     * {@link #approve}). Tunnels disabled with ADMIN or PERMISSION_REVOKED can only be re-enabled by an
     * admin; USER-disabled tunnels by their owner (if the owner currently may create tunnels).
     */
    Tunnel enable(CurrentUser actor, long tunnelId);

    /** Disable: runs the deletion flow on the router, keeps the DB record. */
    Tunnel disable(CurrentUser actor, long tunnelId);

    /** Removes router entries (if any) and the DB record. */
    void delete(CurrentUser actor, long tunnelId);

    /**
     * Admin only: approve a tunnel created by an approval-group member and enable it (runs the
     * creation flow). Once approved, the owner may toggle it like any other tunnel.
     */
    Tunnel approve(CurrentUser actor, long tunnelId);

    /** Admin only: toggle the scrub "pinned" flag. */
    Tunnel setPinned(CurrentUser actor, long tunnelId, boolean pinned);

    /**
     * Retries router removal for disabled tunnels whose deprovisioning failed earlier
     * (routerCleanupPending). Called by the membership job every cycle. Returns how many were cleaned.
     */
    int retryPendingCleanups();

    /** Used by the membership job: disable without user context. Never re-enables. */
    void disableBySystem(long tunnelId, DisabledReason reason, String details);
}
