package ro.alacrity.wgdirector.membership;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.AppUser;
import ro.alacrity.wgdirector.domain.AppUserRepository;

class OidcRefreshMembershipSourceTest {

    private static final String TOKEN_URI = "https://idp.test/token";
    private static final String USERINFO_URI = "https://idp.test/userinfo";

    private MockRestServiceServer server;
    private AppUserRepository repo;
    private JwtDecoder decoder;
    private OidcRefreshMembershipSource source;
    private AppUser user;

    @BeforeEach
    void setUp() {
        RestClient.Builder builder = RestClient.builder();
        server = MockRestServiceServer.bindTo(builder).build();
        repo = mock(AppUserRepository.class);
        decoder = mock(JwtDecoder.class);
        ClientRegistration reg = ClientRegistration.withRegistrationId("authentik")
                .clientId("cid").clientSecret("sec")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://localhost/cb")
                .authorizationUri("https://idp.test/auth").tokenUri(TOKEN_URI)
                .userInfoUri(USERINFO_URI).jwkSetUri("https://idp.test/jwks").build();
        WgDirectorProperties props = new WgDirectorProperties(
                new WgDirectorProperties.Security("groups", java.util.List.of("users"), java.util.List.of("admins"), "authentik", 10, java.util.List.of("requesters"), 2, java.time.Duration.ofHours(8)),
                null, null, null, membership(true), null);
        source = new OidcRefreshMembershipSource(props, new InMemoryClientRegistrationRepository(reg), repo,
                r -> decoder, builder);
        registration = reg;
        user = new AppUser();
        user.setSubject("sub1");
        user.setUsername("alice");
        user.setRefreshToken("old-rt");
    }

    private Jwt jwt(String sub, Object groups) {
        Jwt.Builder b = Jwt.withTokenValue("t").header("alg", "none").subject(sub).issuedAt(Instant.now());
        if (groups != null) {
            b.claim("groups", groups);
        }
        return b.build();
    }

    @Test
    void parsesGroupsAndStoresRotatedToken() {
        server.expect(requestTo(TOKEN_URI))
                .andExpect(header("Authorization", "Basic Y2lkOnNlYw=="))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("grant_type=refresh_token")))
                .andRespond(withSuccess("{\"id_token\":\"x.y.z\",\"refresh_token\":\"new-rt\",\"access_token\":\"at\"}",
                        MediaType.APPLICATION_JSON));
        when(decoder.decode("x.y.z")).thenReturn(jwt("sub1", List.of("users", "other")));

        assertThat(source.currentGroups(user)).contains(Set.of("users", "other"));
        assertThat(user.getRefreshToken()).isEqualTo("new-rt");
        verify(repo).save(user);
        server.verify();
    }

    @Test
    void invalidGrantMeansEmpty() {
        server.expect(requestTo(TOKEN_URI))
                .andRespond(withStatus(HttpStatus.BAD_REQUEST).contentType(MediaType.APPLICATION_JSON)
                        .body("{\"error\":\"invalid_grant\"}"));
        assertThat(source.currentGroups(user)).isEmpty();
    }

    @Test
    void serverErrorThrows() {
        server.expect(requestTo(TOKEN_URI)).andRespond(withServerError());
        assertThatThrownBy(() -> source.currentGroups(user)).isInstanceOf(MembershipLookupException.class);
    }

    @Test
    void missingRefreshTokenFailsClosedByDefault() {
        user.setRefreshToken(null);
        assertThat(source.currentGroups(user)).isEmpty();
    }

    @Test
    void missingRefreshTokenThrowsWhenRevocationDisabled() {
        WgDirectorProperties props = new WgDirectorProperties(
                new WgDirectorProperties.Security("groups", java.util.List.of("users"), java.util.List.of("admins"), "authentik", 10, java.util.List.of("requesters"), 2, java.time.Duration.ofHours(8)),
                null, null, null, membership(false), null);
        var lenient = new OidcRefreshMembershipSource(props, new InMemoryClientRegistrationRepository(registration), repo,
                r -> decoder, org.springframework.web.client.RestClient.builder());
        user.setRefreshToken(null);
        assertThatThrownBy(() -> lenient.currentGroups(user)).isInstanceOf(MembershipLookupException.class);
    }

    private ClientRegistration registration;

    private static WgDirectorProperties.Membership membership(boolean revokeWithoutRefreshToken) {
        return new WgDirectorProperties.Membership(java.time.Duration.ofMinutes(30), "oidc-refresh",
                new WgDirectorProperties.Membership.Authentik(null, null, null), revokeWithoutRefreshToken,
                java.time.Duration.ofHours(2));
    }

    @Test
    void fallsBackToUserInfoWithCommaSeparatedString() {
        server.expect(requestTo(TOKEN_URI))
                .andRespond(withSuccess("{\"access_token\":\"at\"}", MediaType.APPLICATION_JSON));
        server.expect(requestTo(USERINFO_URI)).andExpect(header("Authorization", "Bearer at"))
                .andRespond(withSuccess("{\"sub\":\"sub1\",\"groups\":\"users,admins\"}", MediaType.APPLICATION_JSON));
        assertThat(source.currentGroups(user)).contains(Set.of("users", "admins"));
        assertThat(user.getRefreshToken()).isEqualTo("old-rt");
    }

    @Test
    void badSignatureOrSubjectMismatchThrows() {
        server.expect(requestTo(TOKEN_URI))
                .andRespond(withSuccess("{\"id_token\":\"a.b.c\"}", MediaType.APPLICATION_JSON));
        when(decoder.decode(any())).thenThrow(new JwtException("bad"));
        assertThatThrownBy(() -> source.currentGroups(user)).isInstanceOf(MembershipLookupException.class);
    }

    @Test
    void subjectMismatchThrows() {
        server.expect(requestTo(TOKEN_URI))
                .andRespond(withSuccess("{\"id_token\":\"a.b.c\"}", MediaType.APPLICATION_JSON));
        when(decoder.decode(any())).thenReturn(jwt("someone-else", List.of("users")));
        assertThatThrownBy(() -> source.currentGroups(user)).isInstanceOf(MembershipLookupException.class);
    }

    @Test
    void userInfoWithoutSubIsRejected() {
        server.expect(requestTo(TOKEN_URI))
                .andRespond(withSuccess("{\"access_token\":\"at\"}", MediaType.APPLICATION_JSON));
        server.expect(requestTo(USERINFO_URI))
                .andRespond(withSuccess("{\"groups\":[\"users\"]}", MediaType.APPLICATION_JSON));
        assertThatThrownBy(() -> source.currentGroups(user)).isInstanceOf(MembershipLookupException.class);
    }

    @Test
    void groupClaimsSplitOnCommasOnly() {
        assertThat(GroupClaims.parse("a b, c ,d")).containsExactly("a b", "c", "d");
        assertThat(GroupClaims.parse(List.of(" x ", "y"))).containsExactly("x", "y");
    }

    @SuppressWarnings("unused")
    private static final Map<String, Object> UNUSED = Map.of();
}
