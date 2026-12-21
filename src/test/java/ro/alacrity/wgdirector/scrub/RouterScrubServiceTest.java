package ro.alacrity.wgdirector.scrub;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.AuditService;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.domain.TunnelRepository;
import ro.alacrity.wgdirector.router.DesiredEntries;
import ro.alacrity.wgdirector.router.FakeRouterClient;
import ro.alacrity.wgdirector.router.RouterPaths;

class RouterScrubServiceTest {
    private static final String SECRET = "SUPERSECRETKEYVALUE=";

    private FakeRouterClient router;
    private TunnelRepository repo;
    private AuditService audit;
    private ListAppender<ILoggingEvent> logs;
    private final Tunnel tunnel = tunnel("0A1B", true);

    @BeforeEach
    void setUp() {
        router = new FakeRouterClient();
        repo = mock(TunnelRepository.class);
        audit = mock(AuditService.class);
        when(repo.findAll()).thenReturn(List.of(tunnel));
        Logger l = (Logger) LoggerFactory.getLogger("ro.alacrity.wgdirector.scrub");
        logs = new ListAppender<>();
        logs.start();
        l.addAppender(logs);
        l.setLevel(Level.INFO);
        provision(tunnel);
    }

    private static Tunnel tunnel(String hex, boolean enabled) {
        Tunnel t = new Tunnel();
        t.setHexId(hex);
        t.setEnabled(enabled);
        t.setInterfaceName("wgdir-" + hex);
        t.setListenPort(51820);
        t.setRouterPrivateKey(SECRET);
        t.setClientPublicKey("CLIENTPUB=");
        t.setPresharedKey("PSK=");
        t.setRemoteCidr("10.20.30.0/24");
        t.setRouterAddress("10.20.30.1/24");
        return t;
    }

    private WgDirectorProperties props(boolean correct) {
        return new WgDirectorProperties(null, null,
                new WgDirectorProperties.Router("h", 8728, false, true, null, "u", "p", null, null,
                        Duration.ofSeconds(30), Duration.ofSeconds(10), Duration.ofSeconds(30),
                        Duration.ofMinutes(10), "vpn", 51820, 52819, "wgdir-", 1420, true),
                null, null, new WgDirectorProperties.Scrub("-", correct));
    }

    private RouterScrubService service(boolean correct) {
        return new RouterScrubService(router, repo, audit, props(correct));
    }

    private void provisionOn(ro.alacrity.wgdirector.router.FakeRouterClient r, Tunnel t) {
        DesiredEntries d = DesiredEntries.of(t, 1420);
        r.add(RouterPaths.WIREGUARD, d.wireguardInterface());
        r.add(RouterPaths.WIREGUARD_PEERS, d.peer());
        r.add(RouterPaths.IP_ADDRESS, d.ipAddress());
    }

    private void provision(Tunnel t) {
        DesiredEntries d = DesiredEntries.of(t, 1420);
        add(RouterPaths.WIREGUARD, d.wireguardInterface());
        add(RouterPaths.WIREGUARD_PEERS, d.peer());
        add(RouterPaths.IP_ADDRESS, d.ipAddress());
    }

    private void add(String menu, Map<String, String> attrs) {
        Map<String, String> m = new LinkedHashMap<>(attrs);
        m.put("disabled", "false");
        router.add(menu, m);
    }

    private Map<String, String> first(String menu) {
        return router.menu(menu).get(0);
    }

    private boolean warned(String fragment) {
        return logs.list.stream().anyMatch(e -> e.getLevel() == Level.WARN
                && e.getFormattedMessage().contains(fragment));
    }

    @Test
    void inSyncMakesNoChanges() {
        ScrubReport r = service(true).scrub();
        assertThat(r.failed()).isFalse();
        assertThat(r.findings()).isEmpty();
        verify(audit, never()).record(any(), any(), any(), any());
        assertThat(logs.list).noneMatch(e -> e.getLevel() == Level.WARN);
    }

    @Test
    void manualMtuChangeIsCorrected() {
        first(RouterPaths.WIREGUARD).put("mtu", "1300");
        ScrubReport r = service(true).scrub();
        assertThat(first(RouterPaths.WIREGUARD)).containsEntry("mtu", "1420");
        assertThat(r.count(ScrubReport.Action.CORRECTED)).isEqualTo(1);
        assertThat(warned("entry WGDIR 0A1B has been manually modified (mtu: expected '1420', found '1300') - corrected")).isTrue();
        verify(audit).record(eq("system"), eq("SCRUB_CORRECTED"), eq("0A1B"), any());
    }

    @Test
    void pinnedTunnelIsNotCorrected() {
        tunnel.setPinned(true);
        first(RouterPaths.WIREGUARD).put("mtu", "1300");
        ScrubReport r = service(true).scrub();
        assertThat(first(RouterPaths.WIREGUARD)).containsEntry("mtu", "1300");
        assertThat(r.count(ScrubReport.Action.DIVERGED)).isEqualTo(1);
        assertThat(warned("is not overwritten")).isTrue();
        verify(audit).record(eq("system"), eq("SCRUB_DIVERGED"), eq("0A1B"), any());
    }

    @Test
    void correctFalseOnlyLogs() {
        first(RouterPaths.WIREGUARD).put("mtu", "1300");
        router.menu(RouterPaths.IP_ADDRESS).clear();
        service(false).scrub();
        assertThat(first(RouterPaths.WIREGUARD)).containsEntry("mtu", "1300");
        assertThat(router.menu(RouterPaths.IP_ADDRESS)).isEmpty();
    }

    @Test
    void missingPeerIsRecreated() {
        router.menu(RouterPaths.WIREGUARD_PEERS).clear();
        service(true).scrub();
        assertThat(router.menu(RouterPaths.WIREGUARD_PEERS)).hasSize(1);
        assertThat(first(RouterPaths.WIREGUARD_PEERS)).containsEntry("comment", "WGDIR 0A1B");
        assertThat(warned("entry WGDIR 0A1B /interface/wireguard/peers is missing")).isTrue();
    }

    @Test
    void manuallyDisabledEntryIsReenabled() {
        first(RouterPaths.IP_ADDRESS).put("disabled", "true");
        service(true).scrub();
        assertThat(first(RouterPaths.IP_ADDRESS)).containsEntry("disabled", "false");
    }

    @Test
    void allowedAddressOrderAndOmittedOrEmptyKeysAreNotDivergence() {
        tunnel.setRemoteCidr("10.1.0.0/24");
        // desired has a single address; router lists the same in different spacing
        first(RouterPaths.WIREGUARD_PEERS).put("allowed-address", "10.1.0.0/24");
        first(RouterPaths.WIREGUARD).remove("private-key");
        Tunnel noPsk = tunnel;
        noPsk.setPresharedKey(null);
        first(RouterPaths.WIREGUARD_PEERS).put("preshared-key", "");
        assertThat(service(true).scrub().findings()).isEmpty();
        assertThat(ScrubNormalisation.same("allowed-address", "10.0.0.0/8,10.1.0.0/16", "10.1.0.0/16, 10.0.0.0/8"))
                .isTrue();
    }

    @Test
    void emptyPresharedKeyWhenDesiredIsDivergenceAndRedacted() {
        first(RouterPaths.WIREGUARD_PEERS).put("preshared-key", "");
        service(true).scrub();
        assertThat(first(RouterPaths.WIREGUARD_PEERS)).containsEntry("preshared-key", "PSK=");
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains("PSK="));
        assertThat(warned("preshared-key: expected '<redacted>'")).isTrue();
    }

    @Test
    void maskedSecretsWithMatchingPublicKeyAreInSync() {
        useRealKeys();
        router.maskSecrets = true;
        ScrubReport r = service(true).scrub();
        assertThat(r.findings()).isEmpty();
        verify(audit, never()).record(any(), any(), any(), any());
    }

    @Test
    void maskedPrivateKeyReplacedOnRouterIsDetectedViaPublicKey() {
        useRealKeys();
        first(RouterPaths.WIREGUARD).put("private-key",
                ro.alacrity.wgdirector.tunnel.WireGuardKeys.generateKeyPair().privateKey());
        router.maskSecrets = true;
        ScrubReport r = service(true).scrub();
        assertThat(r.count(ScrubReport.Action.CORRECTED)).isEqualTo(1);
        assertThat(warned("private-key: expected '<redacted>'")).isTrue();
        router.maskSecrets = false;
        assertThat(first(RouterPaths.WIREGUARD)).containsEntry("private-key", tunnel.getRouterPrivateKey());
    }

    private void useRealKeys() {
        var kp = ro.alacrity.wgdirector.tunnel.WireGuardKeys.generateKeyPair();
        tunnel.setRouterPrivateKey(kp.privateKey());
        first(RouterPaths.WIREGUARD).put("private-key", kp.privateKey());
    }

    @Test
    void secretsNeverLogged() {
        first(RouterPaths.WIREGUARD).put("private-key", "OTHERSECRET=");
        service(true).scrub();
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains("SECRET"));
        verify(audit).record(any(), any(), any(), org.mockito.ArgumentMatchers.argThat(s -> !s.contains("SECRET")));
    }

    @Test
    void orphanIsRemoved() {
        Tunnel other = tunnel("FFFF", true);
        provision(other);
        ScrubReport r = service(true).scrub();
        assertThat(router.menu(RouterPaths.WIREGUARD)).hasSize(1);
        assertThat(router.menu(RouterPaths.WIREGUARD_PEERS)).hasSize(1);
        assertThat(router.menu(RouterPaths.IP_ADDRESS)).hasSize(1);
        assertThat(r.count(ScrubReport.Action.ORPHAN_REMOVED)).isEqualTo(3);
        assertThat(warned("orphaned entry WGDIR FFFF")).isTrue();
        verify(audit, org.mockito.Mockito.atLeastOnce()).record(eq("system"), eq("SCRUB_ORPHAN_REMOVED"), eq("FFFF"), any());
    }

    @Test
    void disabledTunnelLeftoversAreRemoved() {
        Tunnel off = tunnel("BEEF", false);
        when(repo.findAll()).thenReturn(List.of(tunnel, off));
        provision(off);
        service(true).scrub();
        assertThat(router.menu(RouterPaths.WIREGUARD)).hasSize(1);
        assertThat(router.menu(RouterPaths.IP_ADDRESS)).hasSize(1);
        assertThat(warned("leftover entry WGDIR BEEF")).isTrue();
    }

    @Test
    void disabledPinnedTunnelLeftoversAreRemoved() {
        Tunnel off = tunnel("BEEF", false);
        off.setPinned(true);
        when(repo.findAll()).thenReturn(List.of(tunnel, off));
        provision(off);
        service(true).scrub();
        assertThat(router.menu(RouterPaths.WIREGUARD)).hasSize(1);
    }

    @Test
    void disabledLeftoversKeptWhenCorrectionIsOff() {
        Tunnel off = tunnel("BEEF", false);
        off.setRouterCleanupPending(true);
        when(repo.findAll()).thenReturn(List.of(tunnel, off));
        provision(off);
        service(false).scrub();
        assertThat(router.menu(RouterPaths.WIREGUARD)).hasSize(2);
        assertThat(off.isRouterCleanupPending()).isTrue();
        verify(repo, org.mockito.Mockito.never()).save(any());
    }

    @Test
    void cleanupPendingFlagClearedAfterSuccessfulRemoval() {
        Tunnel off = tunnel("BEEF", false);
        off.setPinned(true);
        off.setRouterCleanupPending(true);
        when(repo.findAll()).thenReturn(List.of(tunnel, off));
        provision(off);
        service(true).scrub();
        assertThat(off.isRouterCleanupPending()).isFalse();
        verify(repo).save(off);
    }

    @Test
    void cleanupPendingFlagKeptWhenRemovalFails() {
        Tunnel off = tunnel("BEEF", false);
        off.setRouterCleanupPending(true);
        when(repo.findAll()).thenReturn(List.of(tunnel, off));
        var failing = new ro.alacrity.wgdirector.router.FakeRouterClient() {
            @Override
            public synchronized void remove(String path, String id) {
                if (RouterPaths.WIREGUARD.equals(path)) {
                    throw new ro.alacrity.wgdirector.router.RouterException("boom");
                }
                super.remove(path, id);
            }
        };
        provisionOn(failing, tunnel);
        provisionOn(failing, off);
        new RouterScrubService(failing, repo, audit, props(true)).scrub();
        assertThat(off.isRouterCleanupPending()).isTrue();
        verify(repo, org.mockito.Mockito.never()).save(any());
    }

    @Test
    void bareAndNonMatchingCommentsUntouched() {
        router.add(RouterPaths.WIREGUARD, Map.of("name", "a", "comment", "WGDIR"));
        router.add(RouterPaths.WIREGUARD, Map.of("name", "b", "comment", "WGDIR 0a1b"));
        router.add(RouterPaths.WIREGUARD, Map.of("name", "c", "comment", "WGDIR 123"));
        router.add(RouterPaths.WIREGUARD, Map.of("name", "d", "comment", "WGDIR 1234567"));
        router.add(RouterPaths.WIREGUARD, Map.of("name", "e", "comment", "mine"));
        ScrubReport r = service(true).scrub();
        assertThat(router.menu(RouterPaths.WIREGUARD)).hasSize(6);
        assertThat(r.count(ScrubReport.Action.IGNORED)).isEqualTo(4);
        assertThat(warned("unrecognised WGDIR comment")).isTrue();
    }

    @Test
    void duplicatesAreRemoved() {
        provision(tunnel);
        assertThat(router.menu(RouterPaths.WIREGUARD)).hasSize(2);
        service(true).scrub();
        assertThat(router.menu(RouterPaths.WIREGUARD)).hasSize(1);
        assertThat(router.menu(RouterPaths.WIREGUARD_PEERS)).hasSize(1);
        assertThat(router.menu(RouterPaths.IP_ADDRESS)).hasSize(1);
    }

    @Test
    void unreachableRouterGivesFailedReport() {
        router.unreachable = true;
        ScrubReport r = service(true).scrub();
        assertThat(r.failed()).isTrue();
        assertThat(logs.list).anyMatch(e -> e.getLevel() == Level.ERROR);
    }

    @Test
    void oneFailingCorrectionDoesNotAbortTheRest() {
        router.menu(RouterPaths.WIREGUARD_PEERS).clear();
        router.menu(RouterPaths.IP_ADDRESS).clear();
        router.failOnAdd = RouterPaths.WIREGUARD_PEERS;
        ScrubReport r = service(true).scrub();
        assertThat(r.count(ScrubReport.Action.FAILED)).isEqualTo(1);
        assertThat(router.menu(RouterPaths.IP_ADDRESS)).hasSize(1);
    }

    /** Tiny indirection so the test reads clearly. */
    private static final class ScrubNormalisation {
        static boolean same(String key, String a, String b) {
            return RouterScrubServiceAccess.equal(key, a, b);
        }
    }
}
