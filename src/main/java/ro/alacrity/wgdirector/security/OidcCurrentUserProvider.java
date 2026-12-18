package ro.alacrity.wgdirector.security;

import java.util.Optional;
import java.util.Set;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Component;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.AppUser;
import ro.alacrity.wgdirector.domain.AppUserRepository;

/**
 * {@link CurrentUserProvider} backed by the OidcUser in the SecurityContext. Authorization is resolved
 * live on every call from the {@link AppUser} row (kept current by login sync and the membership job),
 * so a demotion takes effect immediately rather than when the session ends. The session authorities
 * only act as an additional upper bound: they can never grant more than the DB row allows.
 */
@Component
public class OidcCurrentUserProvider implements CurrentUserProvider {

    private final GroupMapper mapper;
    private final AppUserRepository users;

    public OidcCurrentUserProvider(WgDirectorProperties props, AppUserRepository users) {
        this.mapper = new GroupMapper(props.security());
        this.users = users;
    }

    @Override
    public Optional<CurrentUser> current() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || !(auth.getPrincipal() instanceof OidcUser user)) {
            return Optional.empty();
        }
        Set<String> groups = mapper.groupsFrom(user.getIdToken().getClaims(),
                user.getUserInfo() != null ? user.getUserInfo().getClaims() : null, user.getAttributes());
        String subject = user.getSubject();
        String username = Usernames.resolve(user.getPreferredUsername(), subject);

        boolean sessionAdmin = hasAuthority(auth, GroupMapper.ROLE_ADMIN);
        boolean sessionUser = hasAuthority(auth, GroupMapper.ROLE_USER);
        boolean sessionRequester = hasAuthority(auth, GroupMapper.ROLE_REQUESTER);

        Optional<AppUser> row = subject == null ? Optional.empty() : users.findBySubject(subject);
        boolean admin = sessionAdmin && row.map(AppUser::isAdmin).orElse(false);
        boolean mayCreate = admin || (sessionUser && row.map(AppUser::isMayCreate).orElse(false));
        boolean requiresApproval = !admin
                && (sessionRequester || row.map(AppUser::isRequiresApproval).orElse(false));
        return Optional.of(new CurrentUser(subject, username, user.getEmail(), user.getFullName(),
                groups, mayCreate, admin, requiresApproval));
    }

    private static boolean hasAuthority(Authentication auth, String role) {
        return auth.getAuthorities().stream().anyMatch(a -> role.equals(a.getAuthority()));
    }
}
