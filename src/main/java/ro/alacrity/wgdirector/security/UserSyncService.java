package ro.alacrity.wgdirector.security;

import java.time.Instant;
import java.util.Set;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import ro.alacrity.wgdirector.domain.AppUser;
import ro.alacrity.wgdirector.domain.AppUserRepository;

/** Upserts the {@link AppUser} row for a user that just logged in. */
@Service
public class UserSyncService {

    private static final Logger log = LoggerFactory.getLogger(UserSyncService.class);

    private final AppUserRepository users;
    private final GroupMapper mapper;

    public UserSyncService(AppUserRepository users, ro.alacrity.wgdirector.config.WgDirectorProperties props) {
        this.users = users;
        this.mapper = new GroupMapper(props.security());
    }

    @Transactional
    public AppUser sync(OidcUser user, String refreshTokenOrNull) {
        Set<String> groups = mapper.groupsFrom(user.getIdToken().getClaims(),
                user.getUserInfo() != null ? user.getUserInfo().getClaims() : null, user.getAttributes());
        String subject = user.getSubject();
        AppUser entity = users.findBySubject(subject).orElseGet(() -> {
            AppUser a = new AppUser();
            a.setSubject(subject);
            return a;
        });
        entity.setUsername(Usernames.resolve(user.getPreferredUsername(), subject));
        entity.setEmail(user.getEmail());
        entity.setDisplayName(user.getFullName());
        entity.setGroups(String.join("\n", groups));
        Instant now = Instant.now();
        entity.setLastLoginAt(now);
        // A login is a successful verification of the user's groups.
        entity.setLastMembershipCheckAt(now);
        entity.setRequiresApproval(mapper.requiresApproval(groups));
        entity.setMayCreate(mapper.mayCreate(groups));
        entity.setAdmin(mapper.isAdmin(groups));
        if (refreshTokenOrNull != null && !refreshTokenOrNull.isBlank()) {
            entity.setRefreshToken(refreshTokenOrNull);
        }
        log.info("User login synced: {} (mayCreate={}, admin={})", entity.getUsername(),
                entity.isMayCreate(), entity.isAdmin());
        return users.save(entity);
    }
}
