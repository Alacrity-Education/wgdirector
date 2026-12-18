package ro.alacrity.wgdirector.domain;

public enum DisabledReason {
    /** Owner switched the tunnel off. */
    USER,
    /** An administrator switched the tunnel off. */
    ADMIN,
    /** Created by a member of the approval group; waiting for an admin to approve it. */
    PENDING_APPROVAL,
    /** The membership re-check found the owner lost the permission group. Never auto re-enabled. */
    PERMISSION_REVOKED
}
