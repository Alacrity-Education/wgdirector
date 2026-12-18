package ro.alacrity.wgdirector.security;

import java.util.Optional;

/** Resolves the {@link CurrentUser} of the current request (from the SecurityContext). */
public interface CurrentUserProvider {
    Optional<CurrentUser> current();

    default CurrentUser require() {
        return current().orElseThrow(() -> new org.springframework.security.access.AccessDeniedException("Not authenticated"));
    }
}
