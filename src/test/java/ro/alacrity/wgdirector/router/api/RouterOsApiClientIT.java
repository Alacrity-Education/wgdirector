package ro.alacrity.wgdirector.router.api;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import ro.alacrity.wgdirector.config.WgDirectorProperties;

/** Runs against the dev RouterOS CHR (127.0.0.1:18728) only when WGDIR_CHR_TEST=1. */
@EnabledIfEnvironmentVariable(named = "WGDIR_CHR_TEST", matches = "1")
class RouterOsApiClientIT {

    @Test
    void roundTripAgainstChr() {
        var r = new WgDirectorProperties.Router("127.0.0.1", 18728, false, true, null, "wgdirector",
                "wgdirector-dev", null, null, Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofSeconds(10),
                Duration.ofMinutes(1), "vpn", 51820, 52819, "wgdir-", 1420, true);
        var props = new WgDirectorProperties(null, null, r, null, null, null);
        RouterOsApiClient c = new RouterOsApiClient(props, new RouterCredentialsProvider(props));
        String path = "/interface/wireguard";
        String name = "wgdir-test-" + UUID.randomUUID().toString().substring(0, 8);
        String id = null;
        try {
            List<Map<String, String>> res = c.print("/system/resource");
            assertThat(res).hasSize(1);
            System.out.println("resource: " + res.get(0).get("version"));

            id = c.add(path, Map.of("name", name, "comment", "WGDIR FFF0"));
            assertThat(id).startsWith("*");
            var found = c.print(path, Map.of("comment", "WGDIR FFF0"));
            assertThat(found).anyMatch(m -> name.equals(m.get("name")));
            c.set(path, id, Map.of("mtu", "1400"));
            assertThat(c.print(path, Map.of("name", name))).first().extracting(m -> m.get("mtu")).isEqualTo("1400");
        } finally {
            if (id != null) {
                c.remove(path, id);
            }
        }
        assertThat(c.print(path, Map.of("name", name))).isEmpty();

        var ping = c.execute("/ping", Map.of("address", "127.0.0.1", "count", "2"), Duration.ofSeconds(5));
        ping.forEach(m -> System.out.println("ping: " + m));
        assertThat(ping).isNotEmpty();
        c.close();
    }
}
