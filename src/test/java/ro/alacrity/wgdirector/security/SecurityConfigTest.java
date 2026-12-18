package ro.alacrity.wgdirector.security;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oidcLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.FilterType;
import org.springframework.context.annotation.Import;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import ro.alacrity.wgdirector.config.WgDirectorProperties;

// Other modules' @ControllerAdvice beans are excluded: this slice only tests the security chain.
@WebMvcTest(controllers = SecurityConfigTest.TestController.class,
        excludeFilters = @ComponentScan.Filter(type = FilterType.ANNOTATION, classes = ControllerAdvice.class))
@ActiveProfiles("test")
@Import({SecurityConfig.class, SecurityConfigTest.TestController.class, SecurityConfigTest.Props.class})
class SecurityConfigTest {

    @TestConfiguration
    @EnableConfigurationProperties(WgDirectorProperties.class)
    static class Props {
        /** Static registration: avoids OIDC discovery over the network. */
        @org.springframework.context.annotation.Bean
        org.springframework.security.oauth2.client.registration.ClientRegistrationRepository clientRegistrationRepository() {
            return new org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository(
                    org.springframework.security.oauth2.client.registration.ClientRegistration.withRegistrationId("authentik")
                            .clientId("test").clientSecret("test")
                            .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.AUTHORIZATION_CODE)
                            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                            .scope("openid")
                            .authorizationUri("http://idp.test/authorize").tokenUri("http://idp.test/token")
                            .jwkSetUri("http://idp.test/jwks").userNameAttributeName("sub").build());
        }
    }

    @RestController
    static class TestController {
        @GetMapping("/")
        String home() { return "home"; }
        @GetMapping("/admin/x")
        String admin() { return "admin"; }
        @PostMapping("/tunnels")
        String create() { return "ok"; }
    }

    @Autowired
    MockMvc mvc;

    @MockitoBean
    UserSyncService userSyncService;

    @MockitoBean
    CurrentUserProvider currentUsers;

    private static java.util.Optional<CurrentUser> user(boolean admin) {
        return java.util.Optional.of(new CurrentUser("s", "u", null, null, java.util.Set.of(), true, admin, false));
    }

    @MockitoBean
    OAuth2AuthorizedClientRepository authorizedClientRepository;

    @Test
    void unauthenticatedRedirectsToProvider() throws Exception {
        mvc.perform(get("/")).andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/oauth2/authorization/authentik"));
    }

    @Test
    void adminForbiddenWhenSessionSaysAdminButLiveStateDoesNot() throws Exception {
        org.mockito.Mockito.when(currentUsers.current()).thenReturn(user(false));
        mvc.perform(get("/admin/x").with(oidcLogin().authorities(new SimpleGrantedAuthority("ROLE_ADMIN"))))
                .andExpect(status().isForbidden());
    }

    @Test
    void expiredSessionIsInvalidatedAndRedirected() throws Exception {
        org.springframework.mock.web.MockHttpSession session = new org.springframework.mock.web.MockHttpSession();
        // creation time is "now"; a filter with zero max age must reject it
        var filter = new SessionAgeFilter(java.time.Duration.ofSeconds(-1), java.time.Clock.systemUTC());
        var req = new org.springframework.mock.web.MockHttpServletRequest("GET", "/tunnels");
        req.setSession(session);
        var resp = new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(req, resp, new org.springframework.mock.web.MockFilterChain());
        org.assertj.core.api.Assertions.assertThat(resp.getRedirectedUrl()).isEqualTo("/");
        org.assertj.core.api.Assertions.assertThat(session.isInvalid()).isTrue();
        var req2 = new org.springframework.mock.web.MockHttpServletRequest("POST", "/tunnels");
        req2.setSession(new org.springframework.mock.web.MockHttpSession());
        var resp2 = new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(req2, resp2, new org.springframework.mock.web.MockFilterChain());
        org.assertj.core.api.Assertions.assertThat(resp2.getStatus()).isEqualTo(401);
    }

    @Test
    void adminForbiddenForUser() throws Exception {
        mvc.perform(get("/admin/x").with(oidcLogin().authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminAllowedForAdmin() throws Exception {
        org.mockito.Mockito.when(currentUsers.current()).thenReturn(user(true));
        mvc.perform(get("/admin/x").with(oidcLogin().authorities(new SimpleGrantedAuthority("ROLE_ADMIN"))))
                .andExpect(status().isOk());
    }

    @Test
    void postWithoutCsrfRejected() throws Exception {
        mvc.perform(post("/tunnels").with(oidcLogin().authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isForbidden());
    }

    @Test
    void securityHeadersPresent() throws Exception {
        mvc.perform(get("/").with(oidcLogin().authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Security-Policy", SecurityConfig.CSP))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("Referrer-Policy", "same-origin"))
                .andExpect(header().string("Permissions-Policy", "camera=(), microphone=(), geolocation=()"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"));
    }
}
