package ro.alacrity.wgdirector;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oidcLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import ro.alacrity.wgdirector.domain.AppUser;
import ro.alacrity.wgdirector.domain.AppUserRepository;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.domain.TunnelRepository;
import ro.alacrity.wgdirector.router.RouterClient;
import ro.alacrity.wgdirector.router.RouterPaths;
import ro.alacrity.wgdirector.security.CurrentUser;
import ro.alacrity.wgdirector.tunnel.TunnelService;

/**
 * Automatic /30 assignment against the real CHR (same prerequisites as {@link ChrEndToEndIT}).
 */
@EnabledIfEnvironmentVariable(named = "WGDIR_CHR_TEST", matches = "1")
@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:postgresql://127.0.0.1:55432/wgdirector",
        "spring.datasource.username=wgdirector",
        "spring.datasource.password=wgdirector",
        "wgdirector.router.host=127.0.0.1",
        "wgdirector.router.port=18728",
        "wgdirector.router.tls=false",
        "wgdirector.router.allow-insecure=true",
        "wgdirector.router.username=wgdirector",
        "wgdirector.router.password=wgdirector-dev",
        "wgdirector.router.endpoint-host=vpn.test",
        "wgdirector.router.listen-port-min=53100",
        "wgdirector.router.listen-port-max=53199",
        "wgdirector.addressing.available=10.12.31.0/24",
        "wgdirector.addressing.auto-allocate-pool=10.12.31.0/24",
        "wgdirector.addressing.auto-allocate-prefix=30",
        "wgdirector.scrub.cron=-",
        "wgdirector.membership.check-interval=1000d"
})
@AutoConfigureMockMvc
class ChrAutoAllocationIT {

    @TestConfiguration
    static class NoNetworkOidc {
        @Bean
        ClientRegistrationRepository clientRegistrationRepository() {
            return new InMemoryClientRegistrationRepository(ClientRegistration.withRegistrationId("authentik")
                    .clientId("test").clientSecret("test")
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                    .scope("openid", "profile", "groups")
                    .authorizationUri("http://idp.test/authorize").tokenUri("http://idp.test/token")
                    .jwkSetUri("http://idp.test/jwks").userInfoUri("http://idp.test/userinfo")
                    .userNameAttributeName("preferred_username").build());
        }
    }

    @Autowired MockMvc mvc;
    @Autowired TunnelRepository tunnels;
    @Autowired TunnelService tunnelService;
    @Autowired RouterClient router;
    @Autowired AppUserRepository appUsers;

    @BeforeEach
    void seedUsers() {
        for (String[] u : new String[][] {{"auto-alice", "false"}, {"auto-admin", "true"}}) {
            AppUser a = appUsers.findBySubject("sub-" + u[0]).orElseGet(AppUser::new);
            a.setSubject("sub-" + u[0]);
            a.setUsername(u[0]);
            a.setMayCreate(true);
            a.setAdmin(Boolean.parseBoolean(u[1]));
            a.setRequiresApproval(false);
            a.setLastMembershipCheckAt(java.time.Instant.now());
            appUsers.save(a);
        }
    }

    @AfterEach
    void cleanup() {
        for (Tunnel t : tunnels.findAll()) {
            if (t.getOwnerUsername().startsWith("auto-")) {
                try {
                    tunnelService.delete(CurrentUser.system(), t.getId());
                } catch (RuntimeException ignored) {
                    tunnels.delete(t);
                }
            }
        }
    }

    private static RequestPostProcessor user(String name, String... roles) {
        return oidcLogin()
                .idToken(t -> t.subject("sub-" + name).claim("preferred_username", name)
                        .claim("groups", List.of("wgdirector-users")))
                .authorities(java.util.Arrays.stream(roles).map(r -> (GrantedAuthority) new SimpleGrantedAuthority(r)).toList());
    }

    private long create(String user, String remote, String... roles) throws Exception {
        String location = mvc.perform(post("/tunnels").with(user(user, roles)).with(csrf())
                        .param("name", "auto").param("remote", remote).param("enabled", "true"))
                .andExpect(status().is3xxRedirection()).andReturn().getResponse().getRedirectedUrl();
        return Long.parseLong(location.substring(location.lastIndexOf('/') + 1));
    }

    @Test
    void usersGetConsecutiveSlash30sProvisionedOnTheRouter() throws Exception {
        // the form tells users the address is automatic
        mvc.perform(get("/tunnels/new").with(user("auto-alice", "ROLE_USER")))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("Assigned automatically")));

        long first = create("auto-alice", "", "ROLE_USER");
        long second = create("auto-alice", "", "ROLE_USER");
        Tunnel a = tunnels.findById(first).orElseThrow();
        Tunnel b = tunnels.findById(second).orElseThrow();
        assertThat(a.getRemoteCidr()).isEqualTo("10.12.31.0/30");
        assertThat(a.getRouterAddress()).isEqualTo("10.12.31.1/30");
        assertThat(a.getClientAddress()).isEqualTo("10.12.31.2/30");
        assertThat(b.getRemoteCidr()).isEqualTo("10.12.31.4/30");

        List<Map<String, String>> addr = router.print(RouterPaths.IP_ADDRESS, Map.of("comment", a.routerComment()));
        assertThat(addr).singleElement().satisfies(m -> {
            assertThat(m.get("address")).isEqualTo("10.12.31.1/30");
            assertThat(m.get("interface")).isEqualTo(a.getInterfaceName());
        });
        assertThat(router.print(RouterPaths.WIREGUARD_PEERS, Map.of("comment", a.routerComment())))
                .singleElement().satisfies(m -> assertThat(m.get("allowed-address")).isEqualTo("10.12.31.0/30"));
        mvc.perform(get("/tunnels/" + first + "/config.conf").with(user("auto-alice", "ROLE_USER")))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("Address = 10.12.31.2/30")));

        // a freed block is reused
        tunnelService.delete(CurrentUser.system(), first);
        assertThat(tunnels.findById(create("auto-alice", "", "ROLE_USER")).orElseThrow().getRemoteCidr())
                .isEqualTo("10.12.31.0/30");
    }

    @Test
    void usersCannotPickANetworkButAdminsCan() throws Exception {
        mvc.perform(post("/tunnels").with(user("auto-alice", "ROLE_USER")).with(csrf())
                        .param("name", "pick").param("remote", "10.12.31.200/30"))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("assigned automatically")));
        long id = create("auto-admin", "10.12.31.200/30", "ROLE_USER", "ROLE_ADMIN");
        assertThat(tunnels.findById(id).orElseThrow().getRemoteCidr()).isEqualTo("10.12.31.200/30");
    }
}
