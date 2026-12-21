package ro.alacrity.wgdirector;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oidcLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import ro.alacrity.wgdirector.domain.DisabledReason;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.domain.TunnelRepository;
import ro.alacrity.wgdirector.router.RouterClient;
import ro.alacrity.wgdirector.router.RouterPaths;
import ro.alacrity.wgdirector.scrub.RouterScrubService;
import ro.alacrity.wgdirector.scrub.ScrubReport;
import ro.alacrity.wgdirector.tunnel.TunnelService;

/**
 * Full-stack test: real Spring context, real PostgreSQL (Flyway + schema validation) and the real
 * RouterOS CHR VM from dev/chr. Run with:
 * <pre>
 *   WGDIRECTOR_DB_PORT=55432 docker compose up -d db
 *   dev/chr/start.sh &amp;&amp; dev/chr/provision.sh
 *   WGDIR_CHR_TEST=1 ./mvnw test -Dtest=ChrEndToEndIT
 * </pre>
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
        "wgdirector.router.listen-port-min=53000",
        "wgdirector.router.listen-port-max=53099",
        "wgdirector.addressing.blacklist=10.66.0.0/16",
        "wgdirector.scrub.cron=-",
        "wgdirector.membership.check-interval=1000d"
})
@AutoConfigureMockMvc
class ChrEndToEndIT {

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
    @Autowired RouterScrubService scrub;
    @Autowired org.springframework.jdbc.core.JdbcTemplate jdbc;
    @Autowired ro.alacrity.wgdirector.domain.AppUserRepository appUsers;

    /** Live authorization reads app_user, so mirror what the login sync would store. */
    private void seedUser(String name, boolean mayCreate, boolean admin, boolean requiresApproval) {
        var u = appUsers.findBySubject("sub-" + name).orElseGet(ro.alacrity.wgdirector.domain.AppUser::new);
        u.setSubject("sub-" + name);
        u.setUsername(name);
        u.setMayCreate(mayCreate);
        u.setAdmin(admin);
        u.setRequiresApproval(requiresApproval);
        u.setLastMembershipCheckAt(java.time.Instant.now());
        appUsers.save(u);
    }

    @org.junit.jupiter.api.BeforeEach
    void seedUsers() {
        seedUser("e2e-alice", true, false, false);
        seedUser("e2e-bob", true, false, false);
        seedUser("e2e-carol", true, false, false);
        seedUser("e2e-dave", true, false, true);
        seedUser("e2e-admin", true, true, false);
    }

    private static RequestPostProcessor user(String name, String... roles) {
        return oidcLogin()
                .idToken(t -> t.subject("sub-" + name).claim("preferred_username", name)
                        .claim("groups", List.of("wgdirector-users")))
                .authorities(java.util.Arrays.stream(roles).map(r -> (org.springframework.security.core.GrantedAuthority) new SimpleGrantedAuthority(r)).toList());
    }

    @AfterEach
    void cleanup() {
        for (Tunnel t : tunnels.findAll()) {
            if (t.getOwnerUsername().startsWith("e2e-")) {
                try {
                    tunnelService.delete(ro.alacrity.wgdirector.security.CurrentUser.system(), t.getId());
                } catch (RuntimeException ignored) {
                    tunnels.delete(t);
                }
            }
        }
    }

    private List<Map<String, String>> entries(String path, Tunnel t) {
        return router.print(path, Map.of("comment", t.routerComment()));
    }

    @Test
    void fullLifecycleAgainstRealRouter() throws Exception {
        // create via the web UI
        MvcResult created = mvc.perform(post("/tunnels").with(user("e2e-alice", "ROLE_USER")).with(csrf())
                        .param("name", "alice laptop").param("remote", "10.77.1.0/24")
                        .param("usePresharedKey", "true").param("enabled", "true"))
                .andExpect(status().is3xxRedirection()).andReturn();
        String location = created.getResponse().getRedirectedUrl();
        long id = Long.parseLong(location.substring(location.lastIndexOf('/') + 1));
        Tunnel t = tunnels.findById(id).orElseThrow();
        assertThat(t.isEnabled()).isTrue();
        assertThat(t.getRouterAddress()).isEqualTo("10.77.1.1/24");
        assertThat(t.getClientAddress()).isEqualTo("10.77.1.2/24");

        // router has interface, peer, address with the WGDIR comment
        assertThat(entries(RouterPaths.WIREGUARD, t)).singleElement()
                .satisfies(m -> {
                    assertThat(m.get("name")).isEqualTo(t.getInterfaceName());
                    assertThat(m.get("public-key")).isEqualTo(t.getRouterPublicKey());
                    assertThat(m.get("listen-port")).isEqualTo(Integer.toString(t.getListenPort()));
                });
        assertThat(entries(RouterPaths.WIREGUARD_PEERS, t)).singleElement()
                .satisfies(m -> {
                    assertThat(m.get("public-key")).isEqualTo(t.getClientPublicKey());
                    assertThat(m.get("allowed-address")).isEqualTo("10.77.1.0/24");
                    assertThat(m.get("preshared-key")).isEqualTo("*****");   // set, but masked without "sensitive"
                });
        assertThat(entries(RouterPaths.IP_ADDRESS, t)).singleElement()
                .satisfies(m -> assertThat(m.get("address")).isEqualTo("10.77.1.1/24"));

        // pages and downloads render
        mvc.perform(get("/").with(user("e2e-alice", "ROLE_USER"))).andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("alice laptop")));
        mvc.perform(get("/tunnels/" + id).with(user("e2e-alice", "ROLE_USER"))).andExpect(status().isOk());
        mvc.perform(get("/tunnels/" + id + "/config.conf").with(user("e2e-alice", "ROLE_USER")))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("Endpoint = vpn.test:" + t.getListenPort())));
        mvc.perform(get("/tunnels/" + id + "/qr.png").with(user("e2e-alice", "ROLE_USER")))
                .andExpect(status().isOk()).andExpect(content().contentType("image/png"));
        // another user cannot see it
        mvc.perform(get("/tunnels/" + id).with(user("e2e-bob", "ROLE_USER"))).andExpect(status().isNotFound());

        // diagnostics: no handshake yet, ping from router to client address times out
        long started = System.nanoTime();
        mvc.perform(post("/tunnels/" + id + "/diagnostics").with(user("e2e-alice", "ROLE_USER")).with(csrf()))
                .andExpect(status().isOk());
        assertThat((System.nanoTime() - started) / 1_000_000).isLessThan(9000);

        // overlap rejected, blacklist rejected
        mvc.perform(post("/tunnels").with(user("e2e-bob", "ROLE_USER")).with(csrf())
                        .param("name", "bob").param("remote", "10.77.1.128/25").param("enabled", "true"))
                .andExpect(status().isUnprocessableEntity());
        mvc.perform(post("/tunnels").with(user("e2e-bob", "ROLE_USER")).with(csrf())
                        .param("name", "bob").param("remote", "10.66.3.4").param("enabled", "true"))
                .andExpect(status().isUnprocessableEntity());

        // disable -> entries gone; enable -> back
        mvc.perform(post("/tunnels/" + id + "/disable").with(user("e2e-alice", "ROLE_USER")).with(csrf()))
                .andExpect(status().is3xxRedirection());
        Tunnel disabled = tunnels.findById(id).orElseThrow();
        assertThat(disabled.isEnabled()).isFalse();
        assertThat(disabled.getDisabledReason()).isEqualTo(DisabledReason.USER);
        assertThat(entries(RouterPaths.WIREGUARD, t)).isEmpty();
        assertThat(entries(RouterPaths.WIREGUARD_PEERS, t)).isEmpty();
        assertThat(entries(RouterPaths.IP_ADDRESS, t)).isEmpty();

        mvc.perform(post("/tunnels/" + id + "/enable").with(user("e2e-alice", "ROLE_USER")).with(csrf()))
                .andExpect(status().is3xxRedirection());
        assertThat(entries(RouterPaths.WIREGUARD, t)).hasSize(1);

        // manual modification on the router -> nightly scrub corrects it
        Map<String, String> iface = entries(RouterPaths.WIREGUARD, t).getFirst();
        // the fixture's API user lacks the "sensitive" policy, like production: secrets are masked
        assertThat(iface.get("private-key")).isEqualTo("*****");
        router.set(RouterPaths.WIREGUARD, iface.get(".id"), Map.of("mtu", "1300"));
        Map<String, String> peer = entries(RouterPaths.WIREGUARD_PEERS, t).getFirst();
        router.remove(RouterPaths.WIREGUARD_PEERS, peer.get(".id"));
        String orphanId = router.add(RouterPaths.WIREGUARD,
                Map.of("name", "wgdir-orphan", "listen-port", "53199", "comment", "WGDIR FFFFF0"));
        ScrubReport report = scrub.scrub();

        assertThat(report.failed()).isFalse();
        assertThat(report.findings()).anyMatch(f -> f.action() == ScrubReport.Action.CORRECTED
                && t.getHexId().equals(f.hexId()) && f.message().contains("mtu"));
        assertThat(report.findings()).noneMatch(f -> f.message().contains("private-key")
                || f.message().contains("preshared-key"));
        assertThat(report.findings()).anyMatch(f -> f.action() == ScrubReport.Action.ORPHAN_REMOVED
                && "FFFFF0".equals(f.hexId()));
        assertThat(entries(RouterPaths.WIREGUARD, t).getFirst().get("mtu")).isEqualTo("1420");
        assertThat(entries(RouterPaths.WIREGUARD_PEERS, t)).hasSize(1);
        assertThat(router.print(RouterPaths.WIREGUARD)).noneMatch(m -> orphanId.equals(m.get(".id")));
        // second scrub: nothing left to do
        ScrubReport clean = scrub.scrub();
        assertThat(clean.findings()).noneMatch(f -> t.getHexId().equals(f.hexId()));

        // membership revoked -> disabled by system, not re-enabled by the user without permission
        seedUser("e2e-alice", false, false, false);
        tunnelService.disableBySystem(id, DisabledReason.PERMISSION_REVOKED, "e2e");
        assertThat(entries(RouterPaths.WIREGUARD, t)).isEmpty();
        // even with a stale session that still carries ROLE_USER
        mvc.perform(post("/tunnels/" + id + "/enable").with(user("e2e-alice", "ROLE_USER")).with(csrf()));
        assertThat(tunnels.findById(id).orElseThrow().isEnabled()).isFalse();
        assertThat(entries(RouterPaths.WIREGUARD, t)).isEmpty();
        seedUser("e2e-alice", true, false, false);

        // delete
        mvc.perform(post("/tunnels/" + id + "/delete").with(user("e2e-alice", "ROLE_USER")).with(csrf())
                        .param("confirm", "true"))
                .andExpect(status().is3xxRedirection());
        assertThat(tunnels.findById(id)).isEmpty();
    }

    @Test
    void singleIpTunnelUsesPointToPointAddress() throws Exception {
        MvcResult created = mvc.perform(post("/tunnels").with(user("e2e-carol", "ROLE_USER")).with(csrf())
                        .param("name", "carol pc").param("remote", "10.77.9.5").param("enabled", "true"))
                .andExpect(status().is3xxRedirection()).andReturn();
        String location = created.getResponse().getRedirectedUrl();
        Tunnel t = tunnels.findById(Long.parseLong(location.substring(location.lastIndexOf('/') + 1))).orElseThrow();
        Map<String, String> addr = entries(RouterPaths.IP_ADDRESS, t).getFirst();
        assertThat(addr.get("address")).isEqualTo("10.255.255.1/32");
        assertThat(addr.get("network")).isEqualTo("10.77.9.5");
        assertThat(scrub.scrub().findings()).noneMatch(f -> t.getHexId().equals(f.hexId()));
    }

    @Test
    void requesterTunnelNeedsAdminApprovalAndAddressesAreImmutable() throws Exception {
        MvcResult created = mvc.perform(post("/tunnels").with(user("e2e-dave", "ROLE_USER", "ROLE_REQUESTER")).with(csrf())
                        .param("name", "dave lab").param("remote", "10.77.20.0/29").param("enabled", "true"))
                .andExpect(status().is3xxRedirection()).andReturn();
        String location = created.getResponse().getRedirectedUrl();
        long id = Long.parseLong(location.substring(location.lastIndexOf('/') + 1));
        Tunnel t = tunnels.findById(id).orElseThrow();
        assertThat(t.isApproved()).isFalse();
        assertThat(t.isEnabled()).isFalse();
        assertThat(t.getDisabledReason()).isEqualTo(DisabledReason.PENDING_APPROVAL);
        assertThat(entries(RouterPaths.WIREGUARD, t)).isEmpty();

        // the requester cannot enable it, nor approve it
        mvc.perform(post("/tunnels/" + id + "/enable").with(user("e2e-dave", "ROLE_USER", "ROLE_REQUESTER")).with(csrf()));
        mvc.perform(post("/admin/tunnels/" + id + "/approve").with(user("e2e-dave", "ROLE_USER", "ROLE_REQUESTER")).with(csrf()))
                .andExpect(status().isForbidden());
        assertThat(tunnels.findById(id).orElseThrow().isEnabled()).isFalse();
        assertThat(entries(RouterPaths.WIREGUARD, t)).isEmpty();

        // admin approves -> provisioned on the router
        mvc.perform(post("/admin/tunnels/" + id + "/approve").with(user("e2e-admin", "ROLE_USER", "ROLE_ADMIN")).with(csrf()))
                .andExpect(status().is3xxRedirection());
        Tunnel approved = tunnels.findById(id).orElseThrow();
        assertThat(approved.isApproved()).isTrue();
        assertThat(approved.isEnabled()).isTrue();
        assertThat(approved.getApprovedBy()).isEqualTo("e2e-admin");
        assertThat(entries(RouterPaths.WIREGUARD, t)).hasSize(1);
        assertThat(entries(RouterPaths.IP_ADDRESS, t)).singleElement()
                .satisfies(m -> assertThat(m.get("address")).isEqualTo("10.77.20.1/29"));

        // once approved the owner can toggle it
        mvc.perform(post("/tunnels/" + id + "/disable").with(user("e2e-dave", "ROLE_USER", "ROLE_REQUESTER")).with(csrf()))
                .andExpect(status().is3xxRedirection());
        assertThat(entries(RouterPaths.WIREGUARD, t)).isEmpty();
        mvc.perform(post("/tunnels/" + id + "/enable").with(user("e2e-dave", "ROLE_USER", "ROLE_REQUESTER")).with(csrf()))
                .andExpect(status().is3xxRedirection());
        assertThat(entries(RouterPaths.WIREGUARD, t)).hasSize(1);

        // remote network / addresses are immutable, even with direct SQL
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        jdbc.update("UPDATE tunnel SET remote_cidr = '10.77.21.0/29' WHERE id = ?", id))
                .hasMessageContaining("immutable");
        // ... and JPA never writes them
        Tunnel attempt = tunnels.findById(id).orElseThrow();
        attempt.setRemoteCidr("10.77.22.0/29");
        attempt.setName("renamed");
        tunnels.saveAndFlush(attempt);
        assertThat(jdbc.queryForObject("SELECT remote_cidr FROM tunnel WHERE id = ?", String.class, id))
                .isEqualTo("10.77.20.0/29");
    }
}
