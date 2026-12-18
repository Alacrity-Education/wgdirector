package ro.alacrity.wgdirector.diagnostics;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.router.RouterClient;
import ro.alacrity.wgdirector.router.RouterException;
import ro.alacrity.wgdirector.router.RouterPaths;

/** Reads peer statistics and pings the client address from the router. Rate limited per tunnel. */
@Service
public class RouterDiagnosticsService implements DiagnosticsService {

    private static final Logger log = LoggerFactory.getLogger(RouterDiagnosticsService.class);
    static final Duration MIN_INTERVAL = Duration.ofSeconds(10);
    static final Duration PING_TIMEOUT = Duration.ofSeconds(5);
    static final int PING_COUNT = 3;

    static final Duration CACHE_TTL = Duration.ofMinutes(10);
    static final int MAX_CONCURRENT = 2;
    static final Duration ACQUIRE_WAIT = Duration.ofSeconds(6);
    static final String BUSY = "Diagnostics are busy, try again in a moment";

    private final RouterClient router;
    private final Clock clock;
    private final Semaphore permits;
    private final Duration acquireWait;
    private final Map<String, DiagnosticsResult> lastRuns = new ConcurrentHashMap<>();

    @Autowired
    public RouterDiagnosticsService(RouterClient router) {
        this(router, Clock.systemUTC());
    }

    RouterDiagnosticsService(RouterClient router, Clock clock) {
        this(router, clock, MAX_CONCURRENT, ACQUIRE_WAIT);
    }

    RouterDiagnosticsService(RouterClient router, Clock clock, int concurrency, Duration acquireWait) {
        this.router = router;
        this.clock = clock;
        this.permits = new Semaphore(concurrency);
        this.acquireWait = acquireWait;
    }

    @Override
    public DiagnosticsResult run(Tunnel t) {
        String target = hostOf(t.getClientAddress());
        if (!t.isEnabled()) {
            return failure(target, "Tunnel is disabled");
        }
        evictStale();
        DiagnosticsResult cached = fresh(t.getHexId());
        if (cached != null) {
            return cached;
        }
        // Router I/O happens outside any map operation; a global semaphore bounds the load on the router.
        boolean acquired;
        try {
            acquired = permits.tryAcquire(acquireWait.toMillis(), TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return failure(target, BUSY);
        }
        if (!acquired) {
            return failure(target, BUSY);
        }
        try {
            cached = fresh(t.getHexId()); // another request for this tunnel may have finished while we waited
            if (cached != null) {
                return cached;
            }
            DiagnosticsResult result = collect(t, target, clock.instant());
            lastRuns.put(t.getHexId(), result);
            return result;
        } finally {
            permits.release();
        }
    }

    private DiagnosticsResult fresh(String hexId) {
        DiagnosticsResult previous = lastRuns.get(hexId);
        if (previous != null && Duration.between(previous.at(), clock.instant()).compareTo(MIN_INTERVAL) < 0) {
            return previous;
        }
        return null;
    }

    private void evictStale() {
        Instant cutoff = clock.instant().minus(CACHE_TTL);
        lastRuns.values().removeIf(r -> r.at().isBefore(cutoff));
    }

    private DiagnosticsResult collect(Tunnel t, String target, Instant now) {
        List<Map<String, String>> peers;
        try {
            peers = router.print(RouterPaths.WIREGUARD_PEERS, Map.of("comment", t.routerComment()));
        } catch (RouterException e) {
            log.warn("Diagnostics for WGDIR {} failed: {}", t.getHexId(), e.getMessage());
            return new DiagnosticsResult(now, false, null, null, null, null, target, 0, 0, null, "Router unreachable");
        }
        if (peers.isEmpty()) {
            return new DiagnosticsResult(now, false, null, null, null, null, target, 0, 0, null,
                    "WireGuard peer not found on the router");
        }
        Map<String, String> peer = peers.get(0);
        String handshake = blankToNull(peer.get("last-handshake"));
        Long rx = parseLong(peer.get("rx"));
        Long tx = parseLong(peer.get("tx"));
        String endpoint = endpoint(peer.get("current-endpoint-address"), peer.get("current-endpoint-port"));

        int sent = PING_COUNT;
        int received = 0;
        String avg = null;
        try {
            List<Map<String, String>> replies = router.execute("/ping",
                    Map.of("address", target, "count", String.valueOf(PING_COUNT)), PING_TIMEOUT);
            // The last reply carrying both totals is the summary.
            for (int i = replies.size() - 1; i >= 0; i--) {
                Map<String, String> r = replies.get(i);
                Long s = parseLong(r.get("sent"));
                Long rc = parseLong(r.get("received"));
                if (s != null && rc != null) {
                    sent = s.intValue();
                    received = rc.intValue();
                    avg = blankToNull(r.get("avg-rtt"));
                    break;
                }
            }
            if (avg == null && received > 0) {
                for (int i = replies.size() - 1; i >= 0; i--) {
                    String time = blankToNull(replies.get(i).get("time"));
                    if (time != null) {
                        avg = time;
                        break;
                    }
                }
            }
        } catch (RouterException e) {
            // Timeout (or ping failure): report as no replies, peer data is still valid.
            log.info("Ping for WGDIR {} timed out or failed: {}", t.getHexId(), e.getMessage());
        }
        return new DiagnosticsResult(now, true, handshake, rx, tx, endpoint, target, sent, received, avg, null);
    }

    private DiagnosticsResult failure(String target, String message) {
        return new DiagnosticsResult(clock.instant(), false, null, null, null, null, target, 0, 0, null, message);
    }

    private static String hostOf(String cidr) {
        if (cidr == null) {
            return null;
        }
        int slash = cidr.indexOf('/');
        return slash >= 0 ? cidr.substring(0, slash) : cidr;
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }

    private static Long parseLong(String s) {
        if (s == null) {
            return null;
        }
        try {
            return Long.parseLong(s.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String endpoint(String addr, String port) {
        if (addr == null || addr.isBlank()) {
            return null;
        }
        String a = addr.contains(":") ? "[" + addr + "]" : addr;
        if (port == null || port.isBlank() || "0".equals(port.trim())) {
            return null; // RouterOS reports port 0 when the peer endpoint is unknown
        }
        return a + ":" + port.trim();
    }
}
