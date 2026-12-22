package ro.alacrity.wgdirector.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.AppUser;
import ro.alacrity.wgdirector.domain.AppUserRepository;

class OidcCurrentUserProviderTest {

    private final AppUserRepository repo = mock(AppUserRepository.class);
    private final WgDirectorProperties props = new WgDirectorProperties(
            new WgDirectorProperties.Security("groups", java.util.List.of("users"), java.util.List.of("admins"), "authentik", 10, java.util.List.of("requesters"), 2,
                    Duration.ofHours(8)), null, null, null, null, null);
    private final OidcCurrentUserProvider provider = new OidcCurrentUserProvider(props, repo);

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    private void login(String username, String... roles) {
        OidcIdToken token = new OidcIdToken("t", Instant.now(), Instant.now().plusSeconds(60),
                Map.of("sub", "s-1", "preferred_username", username));
        var authorities = java.util.Arrays.stream(roles).map(SimpleGrantedAuthority::new).toList();
        DefaultOidcUser principal = new DefaultOidcUser(authorities, token);
        SecurityContextHolder.getContext().setAuthentication(
                new OAuth2AuthenticationToken(principal, authorities, "authentik"));
    }

    private AppUser row(boolean admin, boolean mayCreate, boolean requiresApproval) {
        AppUser a = new AppUser();
        a.setSubject("s-1");
        a.setAdmin(admin);
        a.setMayCreate(mayCreate);
        a.setRequiresApproval(requiresApproval);
        return a;
    }

    @Test
    void dbDemotionOverridesSessionAdmin() {
        login("alice", "ROLE_USER", "ROLE_ADMIN");
        when(repo.findBySubject("s-1")).thenReturn(Optional.of(row(false, true, false)));
        CurrentUser u = provider.current().orElseThrow();
        assertThat(u.admin()).isFalse();
        assertThat(u.mayCreate()).isTrue();
    }

    @Test
    void dbMayCreateFalseRemovesCreate() {
        login("alice", "ROLE_USER");
        when(repo.findBySubject("s-1")).thenReturn(Optional.of(row(false, false, false)));
        assertThat(provider.current().orElseThrow().mayCreate()).isFalse();
    }

    @Test
    void sessionAndDbAdminAgree() {
        login("alice", "ROLE_USER", "ROLE_ADMIN");
        when(repo.findBySubject("s-1")).thenReturn(Optional.of(row(true, true, false)));
        CurrentUser u = provider.current().orElseThrow();
        assertThat(u.admin()).isTrue();
        assertThat(u.mayCreate()).isTrue();
        assertThat(u.requiresApproval()).isFalse();
    }

    @Test
    void dbCannotGrantMoreThanSession() {
        login("alice");
        when(repo.findBySubject("s-1")).thenReturn(Optional.of(row(true, true, false)));
        CurrentUser u = provider.current().orElseThrow();
        assertThat(u.admin()).isFalse();
        assertThat(u.mayCreate()).isFalse();
    }

    @Test
    void noRowMeansNoRights() {
        login("alice", "ROLE_USER", "ROLE_ADMIN");
        when(repo.findBySubject("s-1")).thenReturn(Optional.empty());
        CurrentUser u = provider.current().orElseThrow();
        assertThat(u.admin()).isFalse();
        assertThat(u.mayCreate()).isFalse();
    }

    @Test
    void requiresApprovalFromDbOrSession() {
        login("alice", "ROLE_USER");
        when(repo.findBySubject("s-1")).thenReturn(Optional.of(row(false, true, true)));
        assertThat(provider.current().orElseThrow().requiresApproval()).isTrue();
    }

    @Test
    void reservedUsernameReplacedBySubject() {
        login("System", "ROLE_USER");
        when(repo.findBySubject("s-1")).thenReturn(Optional.empty());
        assertThat(provider.current().orElseThrow().username()).isEqualTo("s-1");
    }
}
