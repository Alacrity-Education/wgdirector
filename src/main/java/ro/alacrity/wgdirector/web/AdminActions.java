package ro.alacrity.wgdirector.web;

/**
 * Admin-triggered maintenance operations, implemented and wired elsewhere. The web module only
 * calls it through an {@code ObjectProvider}; when no bean exists the buttons are hidden.
 */
public interface AdminActions {
    /** Runs the router scrub and returns a short human-readable summary. */
    String runScrub();

    /** Runs the group-membership check and returns a short human-readable summary. */
    String runMembershipCheck();
}
