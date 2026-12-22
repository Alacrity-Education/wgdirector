package ro.alacrity.wgdirector.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.core.authority.AuthorityUtils;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.AppUser;
import ro.alacrity.wgdirector.domain.AppUserRepository;

class UserSyncServiceTest {

    private final AppUserRepository repo = mock(AppUserRepository.class);
    private final WgDirectorProperties props = new WgDirectorProperties(
            new WgDirectorProperties.Security("groups", java.util.List.of("users"), java.util.List.of("admins"), "authentik", 10, java.util.List.of("requesters"), 2, java.time.Duration.ofHours(8)),
            null, null, null, null, null);
    private final UserSyncService service = new UserSyncService(repo, props);

    private DefaultOidcUser user(Map<String, Object> extra) {
        Map<String, Object> claims = new java.util.HashMap<>(extra);
        claims.put("sub", "s-1");
        OidcIdToken token = new OidcIdToken("tok", Instant.now(), Instant.now().plusSeconds(60), claims);
        return new DefaultOidcUser(AuthorityUtils.NO_AUTHORITIES, token);
    }

    @Test
    void createsNewUser() {
        when(repo.findBySubject("s-1")).thenReturn(Optional.empty());
        when(repo.save(any(AppUser.class))).thenAnswer(i -> i.getArgument(0));
        AppUser u = service.sync(user(Map.of("preferred_username", "alice", "email", "a@x.org",
                "name", "Alice", "groups", List.of("users", "admins"))), "refresh");
        assertThat(u.getSubject()).isEqualTo("s-1");
        assertThat(u.getUsername()).isEqualTo("alice");
        assertThat(u.getEmail()).isEqualTo("a@x.org");
        assertThat(u.getDisplayName()).isEqualTo("Alice");
        assertThat(u.getGroups()).isEqualTo("users\nadmins");
        assertThat(u.isMayCreate()).isTrue();
        assertThat(u.isAdmin()).isTrue();
        assertThat(u.getRefreshToken()).isEqualTo("refresh");
        assertThat(u.getLastLoginAt()).isNotNull();
    }

    @Test
    void updatesExistingKeepsRefreshTokenWhenNoneGiven() {
        AppUser existing = new AppUser();
        existing.setSubject("s-1");
        existing.setUsername("old");
        existing.setRefreshToken("kept");
        existing.setAdmin(true);
        existing.setMayCreate(true);
        when(repo.findBySubject("s-1")).thenReturn(Optional.of(existing));
        when(repo.save(any(AppUser.class))).thenAnswer(i -> i.getArgument(0));
        AppUser u = service.sync(user(Map.of("groups", "other")), null);
        assertThat(u).isSameAs(existing);
        assertThat(u.getUsername()).isEqualTo("s-1"); // falls back to sub
        assertThat(u.getRefreshToken()).isEqualTo("kept");
        assertThat(u.isAdmin()).isFalse();
        assertThat(u.isMayCreate()).isFalse();
    }

    @Test
    void setsApprovalFlagAndMembershipCheckTime() {
        when(repo.findBySubject("s-1")).thenReturn(Optional.empty());
        when(repo.save(any(AppUser.class))).thenAnswer(i -> i.getArgument(0));
        AppUser u = service.sync(user(Map.of("preferred_username", "bob", "groups", List.of("requesters"))), null);
        assertThat(u.isRequiresApproval()).isTrue();
        assertThat(u.isMayCreate()).isTrue();
        assertThat(u.getLastMembershipCheckAt()).isNotNull();
    }

    @Test
    void reservedUsernameFallsBackToSubject() {
        when(repo.findBySubject("s-1")).thenReturn(Optional.empty());
        when(repo.save(any(AppUser.class))).thenAnswer(i -> i.getArgument(0));
        assertThat(service.sync(user(Map.of("preferred_username", "SyStem")), null).getUsername()).isEqualTo("s-1");
        assertThat(service.sync(user(Map.of("preferred_username", "a\nb")), null).getUsername()).isEqualTo("s-1");
    }
}
