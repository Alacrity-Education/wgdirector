package ro.alacrity.wgdirector.membership;

import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.AppUser;
import ro.alacrity.wgdirector.domain.AppUserRepository;
import ro.alacrity.wgdirector.domain.AuditService;
import ro.alacrity.wgdirector.domain.DisabledReason;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.domain.TunnelRepository;
import ro.alacrity.wgdirector.tunnel.TunnelService;

/** Periodically re-checks group membership of tunnel owners and disables (never re-enables) tunnels of users who lost it. */
@Component
public class MembershipCheckJob {

    private static final Logger log = LoggerFactory.getLogger(MembershipCheckJob.class);

    /** Outcome of one run. {@code cleanupsRetried} = router cleanups completed by retryPendingCleanups(). */
    public record Summary(int checked, int revoked, int errors, int cleanupsRetried) {
    }

    private final MembershipSource source;
    private final AppUserRepository users;
    private final TunnelRepository tunnels;
    private final TunnelService tunnelService;
    private final AuditService audit;
    private final WgDirectorProperties props;

    public MembershipCheckJob(MembershipSource source, AppUserRepository users, TunnelRepository tunnels,
            TunnelService tunnelService, AuditService audit, WgDirectorProperties props) {
        this.source = source;
        this.users = users;
        this.tunnels = tunnels;
        this.tunnelService = tunnelService;
        this.audit = audit;
        this.props = props;
    }

    @Scheduled(fixedDelayString = "${wgdirector.membership.check-interval:30m}", initialDelayString = "2m")
    public void scheduledCheck() {
        try {
            Summary s = runCheck();
            log.info("Membership check finished: checked={} revoked={} errors={} cleanups={}", s.checked(), s.revoked(),
                    s.errors(), s.cleanupsRetried());
        } catch (RuntimeException e) {
            log.error("Membership check failed", e);
        }
    }

    /**
     * Runs one check over EVERY known user (their flags drive live authorization) and over the owners of
     * enabled tunnels that have no user row at all, then retries pending router cleanups.
     */
    private final java.util.concurrent.atomic.AtomicBoolean running = new java.util.concurrent.atomic.AtomicBoolean();

    /** Runs one membership check; a run that overlaps another (scheduled vs admin button) is skipped. */
    public Summary runCheck() {
        if (!running.compareAndSet(false, true)) {
            log.warn("Membership check already running; skipped overlapping run");
            return new Summary(0, 0, 1, 0);
        }
        try {
            return doRunCheck();
        } finally {
            running.set(false);
        }
    }

    private Summary doRunCheck() {
        int checked = 0;
        int revoked = 0;
        int errors = 0;
        Set<String> known = new HashSet<>();
        for (AppUser user : users.findAll()) {
            known.add(user.getSubject());
            checked++;
            try {
                int[] r = checkUser(user);
                revoked += r[0];
                errors += r[1];
            } catch (RuntimeException e) {
                errors++;
                log.warn("Membership check skipped for user {}: {}", user.getUsername(), e.getMessage());
            }
        }
        try {
            Set<String> orphanLogged = new HashSet<>();
            for (Tunnel t : tunnels.findByEnabledTrue()) {
                if (known.contains(t.getOwnerSubject())) {
                    continue;
                }
                if (orphanLogged.add(t.getOwnerSubject())) {
                    checked++;
                }
                revoked += revokeTunnel(t.getOwnerSubject(), t, "unknown owner") ? 1 : 0;
            }
        } catch (RuntimeException e) {
            errors++;
            log.warn("Orphan-owner check failed: {}", e.getMessage());
        }
        int cleanups = 0;
        try {
            cleanups = tunnelService.retryPendingCleanups();
        } catch (RuntimeException e) {
            errors++;
            log.warn("Retrying pending router cleanups failed: {}", e.getMessage());
        }
        return new Summary(checked, revoked, errors, cleanups);
    }

    /** @return {revokedTunnels, errors} */
    private int[] checkUser(AppUser user) {
        Optional<Set<String>> groups;
        try {
            groups = source.currentGroups(user);
        } catch (RuntimeException e) {
            return new int[] {handleLookupFailure(user, e), 1};
        }
        var sec = props.security();
        boolean admin = false;
        boolean mayCreate = false;
        boolean requiresApproval = false;
        if (groups.isPresent()) {
            Set<String> g = groups.get();
            admin = g.contains(sec.adminGroup());
            boolean inUser = g.contains(sec.userGroup());
            boolean inApproval = g.contains(sec.approvalGroup());
            mayCreate = admin || inUser || inApproval;
            requiresApproval = inApproval && !inUser && !admin;
            user.setGroups(String.join("\n", g));
        }
        user.setAdmin(admin);
        user.setMayCreate(mayCreate);
        user.setRequiresApproval(requiresApproval);
        user.setLastMembershipCheckAt(Instant.now());
        users.save(user);
        int revoked = 0;
        if (!mayCreate) {
            String reason = groups.isPresent() ? "owner no longer in an authorized group"
                    : "owner no longer known or active at the identity provider";
            for (Tunnel t : tunnels.findByOwnerSubjectAndEnabledTrue(user.getSubject())) {
                revoked += revoke(user, t, reason) ? 1 : 0;
            }
        }
        return new int[] {revoked, 0};
    }

    /** Fails closed once the last successful verification is older than the allowed staleness. */
    private int handleLookupFailure(AppUser user, RuntimeException cause) {
        Duration max = props.membership().maxStaleness();
        Instant last = user.getLastMembershipCheckAt();
        boolean stale = last == null || (max != null && last.plus(max).isBefore(Instant.now()));
        if (!stale) {
            log.warn("Membership lookup failed for user {} (last verified {}), keeping state: {}", user.getUsername(),
                    last, cause.getMessage());
            return 0;
        }
        log.error("Membership of user {} could not be verified for > {} (last success {}); treating as revoked: {}",
                user.getUsername(), max, last, cause.getMessage());
        user.setMayCreate(false);
        user.setAdmin(false);
        users.save(user);
        int revoked = 0;
        String reason = "membership could not be verified for > " + max;
        for (Tunnel t : tunnels.findByOwnerSubjectAndEnabledTrue(user.getSubject())) {
            revoked += revoke(user, t, reason) ? 1 : 0;
        }
        return revoked;
    }

    private boolean revoke(AppUser user, Tunnel t, String reason) {
        return revokeTunnel(user.getUsername(), t, reason);
    }

    private boolean revokeTunnel(String owner, Tunnel t, String reason) {
        try {
            tunnelService.disableBySystem(t.getId(), DisabledReason.PERMISSION_REVOKED, reason);
            log.warn("Disabled tunnel {} of user {}: {}", t.getHexId(), owner, reason);
            // disableBySystem() already records the PERMISSION_REVOKED audit event
            return true;
        } catch (RuntimeException e) {
            log.warn("Could not disable tunnel {} of user {}: {}", t.getHexId(), owner, e.getMessage());
            return false;
        }
    }
}
