package ro.alacrity.wgdirector.security;

import java.util.Set;

/**
 * The authenticated user as seen by services. Built from the OIDC principal by the security
 * module (see {@link CurrentUserProvider}). {@code mayCreate} = member of the user, approval or admin group.
 * {@code requiresApproval} = may create, but only via the approval group: their tunnels need admin
 * approval before they can be enabled.
 */
public record CurrentUser(String subject, String username, String email, String displayName,
                          Set<String> groups, boolean mayCreate, boolean admin, boolean requiresApproval) {

    public static CurrentUser system() {
        return new CurrentUser("system", "system", null, "System", Set.of(), true, true, false);
    }
}
