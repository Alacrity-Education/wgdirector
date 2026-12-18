package ro.alacrity.wgdirector.membership;

import java.util.Optional;
import java.util.Set;

import ro.alacrity.wgdirector.domain.AppUser;

/** Looks up a user's current groups at the identity provider without the user being present. */
public interface MembershipSource {
    /**
     * @return the user's current groups; Optional.empty() when the user is gone / deactivated /
     *         the refresh token was revoked (treated as "no permission").
     * @throws MembershipLookupException on transient failures (IdP unreachable) - then nothing is changed.
     */
    Optional<Set<String>> currentGroups(AppUser user);
}
