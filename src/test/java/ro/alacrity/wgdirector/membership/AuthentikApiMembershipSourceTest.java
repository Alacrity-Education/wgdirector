package ro.alacrity.wgdirector.membership;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.AppUser;

class AuthentikApiMembershipSourceTest {

    private MockRestServiceServer server;
    private AuthentikApiMembershipSource source;
    private AppUser user;

    @BeforeEach
    void setUp() {
        RestClient.Builder builder = RestClient.builder();
        server = MockRestServiceServer.bindTo(builder).build();
        WgDirectorProperties props = new WgDirectorProperties(null, null, null, null,
                new WgDirectorProperties.Membership(null, "authentik-api",
                        new WgDirectorProperties.Membership.Authentik("https://auth.test/", "tok", null), true,
                        java.time.Duration.ofHours(2)),
                null);
        source = new AuthentikApiMembershipSource(props, builder);
        user = new AppUser();
        user.setUsername("a b+c");
        user.setSubject("s");
    }

    private void respond(String json) {
        server.expect(requestTo("https://auth.test/api/v3/core/users/?username=a%20b%2Bc"))
                .andExpect(header("Authorization", "Bearer tok"))
                .andRespond(withSuccess(json, MediaType.APPLICATION_JSON));
    }

    @Test
    void activeUserGroups() {
        respond("{\"results\":[{\"pk\":1,\"username\":\"a b+c\",\"is_active\":true,\"groups_obj\":[{\"name\":\"g1\"},{\"name\":\"g2\"}]}]}");
        assertThat(source.currentGroups(user)).contains(Set.of("g1", "g2"));
    }

    @Test
    void inactiveUserEmpty() {
        respond("{\"results\":[{\"username\":\"a b+c\",\"is_active\":false,\"groups_obj\":[{\"name\":\"g1\"}]}]}");
        assertThat(source.currentGroups(user)).isEmpty();
    }

    @Test
    void notFoundEmpty() {
        respond("{\"results\":[]}");
        assertThat(source.currentGroups(user)).isEmpty();
    }

    @Test
    void serverErrorThrows() {
        server.expect(requestTo("https://auth.test/api/v3/core/users/?username=a%20b%2Bc")).andRespond(withServerError());
        assertThatThrownBy(() -> source.currentGroups(user)).isInstanceOf(MembershipLookupException.class);
    }

    @Test
    void usernameMatchIsExactAndCaseSensitive() {
        respond("{\"results\":[{\"username\":\"A B+C\",\"is_active\":true,\"groups_obj\":[{\"name\":\"g1\"}]}]}");
        assertThat(source.currentGroups(user)).isEmpty();
    }

    @Test
    void tokenCommandResultIsCachedForTenMinutes() {
        java.util.concurrent.atomic.AtomicInteger runs = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicReference<java.time.Instant> now =
                new java.util.concurrent.atomic.AtomicReference<>(java.time.Instant.parse("2026-01-01T00:00:00Z"));
        java.time.Clock clock = new java.time.Clock() {
            public java.time.ZoneId getZone() { return java.time.ZoneOffset.UTC; }
            public java.time.Clock withZone(java.time.ZoneId z) { return this; }
            public java.time.Instant instant() { return now.get(); }
        };
        RestClient.Builder b = RestClient.builder();
        MockRestServiceServer srv = MockRestServiceServer.bindTo(b).build();
        WgDirectorProperties props = new WgDirectorProperties(null, null, null, null,
                new WgDirectorProperties.Membership(null, "authentik-api",
                        new WgDirectorProperties.Membership.Authentik("https://auth.test", null, "print-token"), true,
                        java.time.Duration.ofHours(2)), null);
        var src = new AuthentikApiMembershipSource(props, b, cmd -> "tok" + runs.incrementAndGet(), clock);
        String url = "https://auth.test/api/v3/core/users/?username=a%20b%2Bc";
        srv.expect(requestTo(url)).andExpect(header("Authorization", "Bearer tok1"))
                .andRespond(withSuccess("{\"results\":[]}", MediaType.APPLICATION_JSON));
        srv.expect(requestTo(url)).andExpect(header("Authorization", "Bearer tok1"))
                .andRespond(withSuccess("{\"results\":[]}", MediaType.APPLICATION_JSON));
        srv.expect(requestTo(url)).andExpect(header("Authorization", "Bearer tok2"))
                .andRespond(withSuccess("{\"results\":[]}", MediaType.APPLICATION_JSON));
        src.currentGroups(user);
        now.set(now.get().plusSeconds(300));
        src.currentGroups(user);
        assertThat(runs).hasValue(1);
        now.set(now.get().plusSeconds(400));
        src.currentGroups(user);
        assertThat(runs).hasValue(2);
        srv.verify();
    }
}
