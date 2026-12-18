package ro.alacrity.wgdirector.diagnostics;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.router.FakeRouterClient;
import ro.alacrity.wgdirector.router.RouterException;
import ro.alacrity.wgdirector.router.RouterPaths;

class RouterDiagnosticsServiceTest {

    private final FakeRouterClient router = new FakeRouterClient();
    private final AtomicInteger pings = new AtomicInteger();
    private Instant now = Instant.parse("2026-01-01T00:00:00Z");
    private final Clock clock = new Clock() {
        public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        public Clock withZone(java.time.ZoneId z) { return this; }
        public Instant instant() { return now; }
    };
    private RouterDiagnosticsService service;
    private Tunnel tunnel;

    @BeforeEach
    void setUp() {
        service = new RouterDiagnosticsService(router, clock);
        tunnel = new Tunnel();
        tunnel.setHexId("0A1B");
        tunnel.setEnabled(true);
        tunnel.setClientAddress("10.20.30.2/24");
    }

    private void peer(Map<String, String> extra) {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("comment", "WGDIR 0A1B");
        m.putAll(extra);
        router.menu(RouterPaths.WIREGUARD_PEERS).add(m);
    }

    private void ping(List<Map<String, String>> replies) {
        router.onExecute("/ping", args -> {
            pings.incrementAndGet();
            assertThat(args).containsEntry("address", "10.20.30.2");
            return replies;
        });
    }

    @Test
    void answeredPing() {
        peer(Map.of("last-handshake", "1m23s", "rx", "92", "tx", "180",
                "current-endpoint-address", "203.0.113.5", "current-endpoint-port", "4000"));
        ping(List.of(
                Map.of("seq", "0", "host", "10.20.30.2", "time", "49us", "sent", "1", "received", "1",
                        "packet-loss", "0", "avg-rtt", "49us"),
                Map.of("seq", "2", "host", "10.20.30.2", "time", "2ms", "sent", "3", "received", "3",
                        "packet-loss", "0", "min-rtt", "1ms", "avg-rtt", "1500us", "max-rtt", "2ms")));
        DiagnosticsResult r = service.run(tunnel);
        assertThat(r.error()).isNull();
        assertThat(r.peerPresent()).isTrue();
        assertThat(r.lastHandshake()).isEqualTo("1m23s");
        assertThat(r.rxBytes()).isEqualTo(92L);
        assertThat(r.txBytes()).isEqualTo(180L);
        assertThat(r.currentEndpoint()).isEqualTo("203.0.113.5:4000");
        assertThat(r.pingTarget()).isEqualTo("10.20.30.2");
        assertThat(r.pingSent()).isEqualTo(3);
        assertThat(r.pingReceived()).isEqualTo(3);
        assertThat(r.pingAvgRtt()).isEqualTo("1500us");
    }

    @Test
    void neverHandshakedUnknownEndpointAndPingTimeout() {
        peer(Map.of("rx", "0", "tx", "0", "current-endpoint-address", "", "current-endpoint-port", "0"));
        ping(List.of(Map.of("seq", "2", "host", "10.20.30.2", "status", "timeout", "sent", "3", "received", "0",
                "packet-loss", "100")));
        DiagnosticsResult r = service.run(tunnel);
        assertThat(r.lastHandshake()).isNull();
        assertThat(r.currentEndpoint()).isNull();
        assertThat(r.pingSent()).isEqualTo(3);
        assertThat(r.pingReceived()).isZero();
        assertThat(r.pingAvgRtt()).isNull();
        assertThat(r.error()).isNull();
    }

    @Test
    void pingExceptionCountsAsNoReplies() {
        peer(Map.of());
        router.onExecute("/ping", a -> { throw new RouterException("timeout"); });
        DiagnosticsResult r = service.run(tunnel);
        assertThat(r.peerPresent()).isTrue();
        assertThat(r.pingReceived()).isZero();
        assertThat(r.error()).isNull();
    }

    @Test
    void missingPeer() {
        DiagnosticsResult r = service.run(tunnel);
        assertThat(r.peerPresent()).isFalse();
        assertThat(r.error()).isNotNull();
    }

    @Test
    void disabledTunnelDoesNotContactRouter() {
        router.unreachable = true;
        tunnel.setEnabled(false);
        assertThat(service.run(tunnel).error()).isEqualTo("Tunnel is disabled");
    }

    @Test
    void routerFailure() {
        router.unreachable = true;
        DiagnosticsResult r = service.run(tunnel);
        assertThat(r.error()).isEqualTo("Router unreachable");
        assertThat(r.error()).doesNotContain("fake");
    }

    @Test
    void rateLimited() {
        peer(Map.of());
        ping(List.of(Map.of("sent", "3", "received", "3", "avg-rtt", "1ms")));
        DiagnosticsResult first = service.run(tunnel);
        now = now.plus(Duration.ofSeconds(9));
        assertThat(service.run(tunnel)).isSameAs(first);
        assertThat(pings).hasValue(1);
        now = now.plus(Duration.ofSeconds(2));
        assertThat(service.run(tunnel)).isNotSameAs(first);
        assertThat(pings).hasValue(2);
    }

    @Test
    void busyWhenNoPermitAvailable() {
        peer(Map.of());
        var busy = new RouterDiagnosticsService(router, clock, 0, Duration.ofMillis(50));
        DiagnosticsResult r = busy.run(tunnel);
        assertThat(r.error()).isEqualTo("Diagnostics are busy, try again in a moment");
    }

    @Test
    void permitReleasedAfterFailure() {
        var one = new RouterDiagnosticsService(router, clock, 1, Duration.ofMillis(50));
        router.unreachable = true;
        assertThat(one.run(tunnel).error()).isEqualTo("Router unreachable");
        now = now.plus(Duration.ofSeconds(11));
        router.unreachable = false;
        peer(Map.of());
        ping(List.of(Map.of("sent", "3", "received", "3")));
        assertThat(one.run(tunnel).error()).isNull();
    }

    @Test
    void concurrencyIsBoundedAndNotInsideMapCompute() throws Exception {
        var inFlight = new AtomicInteger();
        var max = new AtomicInteger();
        router.onExecute("/ping", a -> {
            max.accumulateAndGet(inFlight.incrementAndGet(), Math::max);
            try { Thread.sleep(150); } catch (InterruptedException ignored) { }
            inFlight.decrementAndGet();
            return List.of(Map.of("sent", "3", "received", "3"));
        });
        var svc = new RouterDiagnosticsService(router, clock);
        try (var ex = java.util.concurrent.Executors.newFixedThreadPool(6)) {
            var futures = new java.util.ArrayList<java.util.concurrent.Future<DiagnosticsResult>>();
            for (int i = 0; i < 6; i++) {
                Tunnel t = new Tunnel();
                t.setHexId("0A1" + i);
                router.menu(RouterPaths.WIREGUARD_PEERS).add(new LinkedHashMap<>(Map.of("comment", "WGDIR 0A1" + i)));
                t.setEnabled(true);
                t.setClientAddress("10.20.30.2/24");
                futures.add(ex.submit(() -> svc.run(t)));
            }
            for (var f : futures) {
                f.get();
            }
        }
        assertThat(max.get()).isBetween(1, 2);
    }

    @Test
    void staleCacheEntriesEvicted() throws Exception {
        peer(Map.of());
        ping(List.of(Map.of("sent", "3", "received", "3")));
        service.run(tunnel);
        now = now.plus(Duration.ofMinutes(11));
        Tunnel other = new Tunnel();
        other.setHexId("0A1C");
        other.setEnabled(true);
        other.setClientAddress("10.20.30.2/24");
        service.run(other);
        var f = RouterDiagnosticsService.class.getDeclaredField("lastRuns");
        f.setAccessible(true);
        assertThat(new java.util.ArrayList<Object>(((Map<?, ?>) f.get(service)).keySet())).containsExactly("0A1C");
    }
}
