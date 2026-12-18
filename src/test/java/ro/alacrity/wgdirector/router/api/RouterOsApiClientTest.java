package ro.alacrity.wgdirector.router.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.router.RouterException;

class RouterOsApiClientTest {

    private FakeRouterOsServer server;
    private RouterOsApiClient client;

    @AfterEach
    void tearDown() throws Exception {
        if (client != null) {
            client.close();
        }
        if (server != null) {
            server.close();
        }
    }

    private WgDirectorProperties props(String password) {
        WgDirectorProperties.Router r = new WgDirectorProperties.Router("127.0.0.1", server.port(), false, true, null,
                "admin", password, null, null, Duration.ofSeconds(5), Duration.ofSeconds(2), Duration.ofSeconds(2),
                Duration.ofMinutes(1), "vpn", 51820, 52819, "wgdir-", 1420, true);
        return new WgDirectorProperties(null, null, r, null, null, null);
    }

    private RouterOsApiClient start(String password, FakeRouterOsServer.Handler h) throws Exception {
        server = new FakeRouterOsServer(h);
        WgDirectorProperties p = props(password);
        client = new RouterOsApiClient(p, new RouterCredentialsProvider(p));
        return client;
    }

    @Test
    void printWithQueryAndEmpty() throws Exception {
        start("good", (s, r) -> {
            if (s.contains("?comment=WGDIR 0A1B")) {
                r.send("!re", "=.id=*1", "=name=wgdir-0A1B", "=comment=WGDIR 0A1B");
                r.send("!done");
            } else {
                r.send("!empty");
                r.send("!done");
            }
        });
        List<Map<String, String>> res = client.print("/interface/wireguard", Map.of("comment", "WGDIR 0A1B"));
        assertThat(res).containsExactly(Map.of(".id", "*1", "name", "wgdir-0A1B", "comment", "WGDIR 0A1B"));
        assertThat(server.received.get(1).get(0)).isEqualTo("/interface/wireguard/print");
        assertThat(client.print("/ip/address")).isEmpty();
        assertThat(server.received.get(0)).contains("/login", "=name=admin", "=password=good");
    }

    @Test
    void addReturnsRetSetRemove() throws Exception {
        start("good", (s, r) -> {
            if (s.get(0).endsWith("/add")) {
                r.send("!done", "=ret=*3");
            } else {
                r.send("!done");
            }
        });
        assertThat(client.add("/ip/address", Map.of("address", "10.0.0.1/24"))).isEqualTo("*3");
        client.set("/ip/address", "*3", Map.of("comment", "x"));
        client.remove("/ip/address", "*3");
        assertThat(server.received.get(1)).contains("/ip/address/add", "=address=10.0.0.1/24");
        assertThat(server.received.get(2)).contains("/ip/address/set", "=.id=*3", "=comment=x");
        assertThat(server.received.get(3)).contains("/ip/address/remove", "=.id=*3");
    }

    @Test
    void trapThrowsAndConnectionStaysInSync() throws Exception {
        start("good", (s, r) -> {
            if (s.get(0).endsWith("/remove")) {
                r.send("!trap", "=category=3", "=message=no such item (4)");
                r.send("!done");
            } else {
                r.send("!re", "=a=b");
                r.send("!done");
            }
        });
        assertThatThrownBy(() -> client.remove("/ip/address", "*9"))
                .isInstanceOf(RouterException.class).hasMessageContaining("no such item");
        assertThat(client.print("/x")).containsExactly(Map.of("a", "b"));
        assertThat(server.connections).isEqualTo(1);
    }

    @Test
    void loginFailure() throws Exception {
        start("bad", (s, r) -> r.send("!done"));
        assertThatThrownBy(() -> client.print("/x")).isInstanceOf(RouterException.class)
                .hasMessageContaining("login failed");
    }

    @Test
    void fatalClosesConnection() throws Exception {
        start("good", (s, r) -> r.send("!fatal", "bye"));
        assertThatThrownBy(() -> client.print("/x")).isInstanceOf(RouterException.class);
    }

    @Test
    void executeCollectsReplies() throws Exception {
        start("good", (s, r) -> {
            r.send("!re", "=seq=0", "=status=timeout");
            r.send("!re", "=seq=1", "=status=timeout");
            r.send("!done");
        });
        List<Map<String, String>> res = client.execute("/ping", Map.of("address", "192.0.2.1", "count", "2"),
                Duration.ofSeconds(2));
        assertThat(res).hasSize(2);
        assertThat(server.received.get(1)).contains("/ping", "=address=192.0.2.1", "=count=2");
    }

    @Test
    void executeTimeoutThrows() throws Exception {
        start("good", (s, r) -> r.send("!re", "=seq=0")); // never sends !done
        long t = System.nanoTime();
        assertThatThrownBy(() -> client.execute("/ping", Map.of("address", "x"), Duration.ofMillis(300)))
                .isInstanceOf(RouterException.class).hasMessageContaining("timed out");
        assertThat(Duration.ofNanos(System.nanoTime() - t)).isLessThan(Duration.ofSeconds(2));
    }

    @Test
    void printReconnectsAfterDroppedConnection() throws Exception {
        int[] n = {0};
        start("good", (s, r) -> {
            if (n[0]++ == 0) {
                server.server.close(); // not used; instead drop by throwing
            }
        });
        // simpler scenario: server closes first connection after login without answering
        server.close();
        server = new FakeRouterOsServer((s, r) -> {
            if (server.connections == 1) {
                throw new java.io.IOException("drop");
            }
            r.send("!re", "=k=v");
            r.send("!done");
        });
        WgDirectorProperties p = props("good");
        client.close();
        client = new RouterOsApiClient(p, new RouterCredentialsProvider(p));
        assertThat(client.print("/x")).containsExactly(Map.of("k", "v"));
        assertThat(server.connections).isEqualTo(2);
    }

    @Test
    void masksSecrets() {
        assertThat(RouterOsApiClient.mask(List.of("/add", "=private-key=abc", "=name=x", "=password=p")))
                .containsExactly("/add", "=private-key=***", "=name=x", "=password=***");
    }

    private static WgDirectorProperties insecure(boolean tls, boolean verify, boolean allow) {
        var r = new WgDirectorProperties.Router("127.0.0.1", 1, tls, verify, null, "a", "b", null, null,
                Duration.ofSeconds(5), Duration.ofSeconds(2), Duration.ofSeconds(2), Duration.ofMinutes(1), "vpn",
                51820, 52819, "wgdir-", 1420, allow);
        return new WgDirectorProperties(null, null, r, null, null, null);
    }

    @Test
    void refusesInsecureConfigurationUnlessAllowed() {
        for (boolean[] c : new boolean[][] {{false, true}, {true, false}, {false, false}}) {
            var p = insecure(c[0], c[1], false);
            assertThatThrownBy(() -> new RouterOsApiClient(p, new RouterCredentialsProvider(p)))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("wgdirector.router.allow-insecure");
        }
        var ok = insecure(false, true, true);
        new RouterOsApiClient(ok, new RouterCredentialsProvider(ok)).close();
        var secure = insecure(true, true, false);
        new RouterOsApiClient(secure, new RouterCredentialsProvider(secure)).close();
    }

    @Test
    void oversizedWordDropsConnection() throws Exception {
        start("good", (s, r) -> {
            // word of 1 MiB + 1 announced; the client must not try to read it
            r.send("!re", "=k=" + "x".repeat(ApiWireCodec.MAX_WORD));
        });
        assertThatThrownBy(() -> client.print("/x")).isInstanceOf(RouterException.class)
                .hasMessageContaining("size limits");
        assertThat(server.connections).isEqualTo(1); // size violations are not retried
    }

    @Test
    void tooManyWordsRejected() throws Exception {
        start("good", (s, r) -> {
            String[] w = new String[ApiWireCodec.MAX_WORDS + 5];
            java.util.Arrays.fill(w, "=a=b");
            w[0] = "!re";
            r.send(w);
        });
        assertThatThrownBy(() -> client.print("/x")).isInstanceOf(RouterException.class)
                .hasMessageContaining("size limits");
    }

    @Test
    void totalReplyCapped() throws Exception {
        String big = "=k=" + "y".repeat(ApiWireCodec.MAX_WORD - 10);
        start("good", (s, r) -> {
            for (int i = 0; i < 40; i++) {
                r.send("!re", big);
            }
            r.send("!done");
        });
        assertThatThrownBy(() -> client.print("/x")).isInstanceOf(RouterException.class)
                .hasMessageContaining("size limits");
    }
}
