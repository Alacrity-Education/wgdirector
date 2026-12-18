package ro.alacrity.wgdirector.admin;

import org.springframework.stereotype.Component;

import ro.alacrity.wgdirector.domain.AuditService;
import ro.alacrity.wgdirector.membership.MembershipCheckJob;
import ro.alacrity.wgdirector.scrub.RouterScrubService;
import ro.alacrity.wgdirector.scrub.ScrubReport;
import ro.alacrity.wgdirector.security.CurrentUserProvider;
import ro.alacrity.wgdirector.web.AdminActions;

/** Wires the admin "run now" buttons to the scrub and membership jobs. */
@Component
public class DefaultAdminActions implements AdminActions {

    private final RouterScrubService scrubService;
    private final MembershipCheckJob membershipCheckJob;
    private final CurrentUserProvider currentUser;
    private final AuditService audit;

    public DefaultAdminActions(RouterScrubService scrubService, MembershipCheckJob membershipCheckJob,
                               CurrentUserProvider currentUser, AuditService audit) {
        this.scrubService = scrubService;
        this.membershipCheckJob = membershipCheckJob;
        this.currentUser = currentUser;
        this.audit = audit;
    }

    @Override
    public String runScrub() {
        requireAdmin("SCRUB_TRIGGERED");
        ScrubReport r = scrubService.scrub();
        if (r.failed()) {
            return "Scrub failed: " + r.failureMessage();
        }
        return "%d tunnels checked, %d corrected, %d diverged (not overwritten), %d removed, %d ignored, %d failed."
                .formatted(r.tunnelsChecked(), r.count(ScrubReport.Action.CORRECTED), r.count(ScrubReport.Action.DIVERGED),
                        r.count(ScrubReport.Action.ORPHAN_REMOVED), r.count(ScrubReport.Action.IGNORED),
                        r.count(ScrubReport.Action.FAILED));
    }

    @Override
    public String runMembershipCheck() {
        requireAdmin("MEMBERSHIP_CHECK_TRIGGERED");
        MembershipCheckJob.Summary s = membershipCheckJob.runCheck();
        return "%d users checked, %d lost permission, %d lookup errors."
                .formatted(s.checked(), s.revoked(), s.errors());
    }

    private void requireAdmin(String action) {
        var user = currentUser.require();
        if (!user.admin()) {
            throw new org.springframework.security.access.AccessDeniedException("admin only");
        }
        audit.record(user.username(), action, null, null);
    }
}
