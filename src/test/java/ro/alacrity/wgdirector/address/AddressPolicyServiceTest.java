package ro.alacrity.wgdirector.address;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.domain.TunnelRepository;
import ro.alacrity.wgdirector.router.FakeRouterClient;
import ro.alacrity.wgdirector.router.RouterPaths;

class AddressPolicyServiceTest {

    private TunnelRepository repo;
    private final List<Tunnel> existing = new ArrayList<>();

    @BeforeEach
    void setUp() {
        repo = mock(TunnelRepository.class);
        when(repo.findAll()).thenAnswer(i -> List.copyOf(existing));
    }

    private final FakeRouterClient router = new FakeRouterClient();

    private AddressPolicyService service(List<String> available, List<String> white, List<String> black,
                                         String ptp, int minPrefix) {
        return service(available, white, black, ptp, minPrefix, false);
    }

    private AddressPolicyService service(List<String> available, List<String> white, List<String> black,
                                         String ptp, int minPrefix, boolean checkRouter) {
        return service(available, white, black, ptp, minPrefix, checkRouter, "", 30);
    }

    private AddressPolicyService service(List<String> available, List<String> white, List<String> black,
                                         String ptp, int minPrefix, boolean checkRouter, String pool, int poolPrefix) {
        var rt = new WgDirectorProperties.Router("h", 8729, true, true, null, "u", "p", null, null, null, null, null,
                null, "vpn", 51820, 52819, "wgdir-", 1420, false);
        var props = new WgDirectorProperties(null,
                new WgDirectorProperties.Addressing(available, white, black, ptp, minPrefix, checkRouter, pool, poolPrefix),
                rt, null, null, null);
        var s = new AddressPolicyService(props, repo, router);
        s.init();
        return s;
    }

    private AddressPolicyService layered() {
        return service(List.of("10.0.0.0/8"), List.of("10.10.5.0/24"), List.of("10.10.0.0/16"), "10.255.255.1", 24);
    }

    private AddressPolicyService defaults() {
        return service(List.of("10.0.0.0/8"), List.of(), List.of(), "10.255.255.1", 24);
    }

    private void addTunnel(long id, String hex, String cidr) {
        Tunnel t = new Tunnel();
        t.setId(id);
        t.setHexId(hex);
        t.setRemoteCidr(cidr);
        existing.add(t);
    }

    private void assertRejected(AddressPolicyService s, String req, boolean admin, String msgPart) {
        assertThatThrownBy(() -> s.validateAndPlan(req, null, admin))
                .isInstanceOf(AddressRejectedException.class).hasMessageContaining(msgPart);
    }

    // ---- layered whitelist / blacklist example ----

    @Test
    void layeredRules() {
        var s = layered();
        assertThat(s.validateAndPlan("10.10.5.0/25", null, true).remoteCidr()).isEqualTo("10.10.5.0/25");
        assertRejected(s, "10.10.6.0/24", true, "blacklisted");
        assertRejected(s, "10.10.0.0/16", true, "blacklisted");
        assertRejected(s, "10.0.0.0/12", true, "contains blacklisted network 10.10.0.0/16");
        assertThat(s.validateAndPlan("10.20.0.0/24", null, false).remoteCidr()).isEqualTo("10.20.0.0/24");
    }

    @Test
    void denyWinsOnEqualPrefix() {
        var s = service(List.of("10.0.0.0/8"), List.of("10.1.0.0/16"), List.of("10.1.0.0/16"), "10.255.255.1", 24);
        assertRejected(s, "10.1.2.0/24", false, "blacklisted");
    }

    @Test
    void blacklistInsideWhitelistInsideBlacklist() {
        var s = service(List.of("10.0.0.0/8"), List.of("10.1.0.0/16"), List.of("10.0.0.0/12", "10.1.2.0/24"), "10.255.255.1", 24);
        assertThat(s.validateAndPlan("10.1.3.0/24", null, false)).isNotNull();
        assertRejected(s, "10.1.2.0/24", false, "blacklisted");
        assertRejected(s, "10.2.0.0/24", false, "blacklisted");
    }

    @Test
    void outsideAvailableRejected() {
        assertRejected(defaults(), "192.168.1.0/24", true, "not inside any permitted");
        assertRejected(defaults(), "11.0.0.0/24", true, "not inside any permitted");
    }

    @Test
    void whitelistDoesNotExtendAvailable() {
        var s = service(List.of("10.0.0.0/8"), List.of("192.168.1.0/24"), List.of(), "10.255.255.1", 24);
        assertRejected(s, "192.168.1.0/24", true, "not inside any permitted");
    }

    @Test
    void networkLargerThanAvailableClassRejected() {
        var s = service(List.of("10.1.0.0/16"), List.of(), List.of(), "10.255.255.1", 8);
        assertRejected(s, "10.0.0.0/8", true, "not inside any permitted");
    }

    // ---- host bits / special ranges / parsing ----

    @Test
    void hostBitsSuggestNetwork() {
        assertRejected(defaults(), "10.1.2.3/24", true, "did you mean 10.1.2.0/24");
    }

    @Test
    void reservedRanges() {
        var s = service(List.of("0.0.0.0/0"), List.of(), List.of(), "10.255.255.1", 24);
        for (String r : List.of("0.0.0.0/0", "0.0.0.0/8", "0.1.2.0/24", "127.0.0.0/8", "127.0.0.1", "169.254.1.0/24",
                "224.0.0.0/4", "239.1.1.1", "240.0.0.0/4", "255.255.255.255", "128.0.0.0/1")) {
            assertThatThrownBy(() -> s.validateAndPlan(r, null, true))
                    .as(r).isInstanceOf(AddressRejectedException.class);
        }
        assertThat(s.validateAndPlan("172.16.0.0/24", null, true)).isNotNull();
    }

    @Test
    void parseErrorsBecomeRejections() {
        var s = defaults();
        assertRejected(s, "", true, "enter");
        assertRejected(s, null, true, "enter");
        assertRejected(s, "010.1.1.1", true, "not a valid");
        assertRejected(s, "fe80::1", true, "IPv4");
        assertRejected(s, "10.1.1.1/33", true, "Prefix");
        assertRejected(s, "evil.example.com", true, "not a valid");
    }

    @Test
    void surroundingWhitespaceIsStripped() {
        assertThat(defaults().validateAndPlan("  10.1.2.0/24 ", null, false).remoteCidr()).isEqualTo("10.1.2.0/24");
    }

    // ---- admin vs user prefix ----

    @Test
    void userPrefixLimit() {
        var s = defaults();
        assertRejected(s, "10.1.0.0/16", false, "smallest allowed prefix is /24");
        assertThat(s.validateAndPlan("10.1.0.0/16", null, true).routerAddress()).isEqualTo("10.1.0.1/16");
        assertThat(s.validateAndPlan("10.1.0.0/24", null, false)).isNotNull();
        assertThat(s.validateAndPlan("10.1.0.5", null, false)).isNotNull();
    }

    // ---- existing tunnels ----

    @Test
    void overlapWithExistingTunnels() {
        addTunnel(1, "A1B2", "10.5.0.0/24");
        addTunnel(2, "C3D4", "10.6.6.6/32");
        var s = defaults();
        assertThatThrownBy(() -> s.validateAndPlan("10.5.0.0/24", null, false))
                .isInstanceOf(AddressRejectedException.class).hasMessageContaining("A1B2");
        assertRejected(s, "10.5.0.128/25", false, "A1B2");   // inside existing
        assertRejected(s, "10.6.6.0/24", false, "C3D4");     // contains existing
        assertRejected(s, "10.6.6.6", false, "C3D4");
        assertRejected(s, "10.0.0.0/12", true, "A1B2");
        assertThat(s.validateAndPlan("10.5.1.0/24", null, false)).isNotNull();
    }

    @Test
    void excludeTunnelIdAllowsOwnNetwork() {
        addTunnel(1, "A1B2", "10.5.0.0/24");
        var s = defaults();
        assertThat(s.validateAndPlan("10.5.0.0/24", 1L, false)).isNotNull();
        assertRejected(s, "10.5.0.0/24", false, "A1B2");
    }

    @Test
    void conflictMessageDoesNotLeakOwner() {
        Tunnel t = new Tunnel();
        t.setId(9L);
        t.setHexId("ABCD");
        t.setRemoteCidr("10.9.0.0/24");
        t.setOwnerSubject("secret-subject-123");
        existing.add(t);
        assertThatThrownBy(() -> defaults().validateAndPlan("10.9.0.0/24", null, false))
                .hasMessageContaining("ABCD").hasMessageNotContaining("secret-subject-123");
    }

    // ---- ptp address ----

    @Test
    void mustNotContainPtpAddress() {
        var s = defaults();
        assertRejected(s, "10.255.255.1", true, "point-to-point");
        assertRejected(s, "10.255.255.0/24", true, "point-to-point");
        assertRejected(s, "10.255.0.0/16", true, "point-to-point");
        assertThat(s.validateAndPlan("10.255.255.2", null, true)).isNotNull();
        assertThat(s.validateAndPlan("10.255.254.0/24", null, true)).isNotNull();
    }

    // ---- plans ----

    @Test
    void planForSingleIp() {
        AddressPlan p = defaults().validateAndPlan("10.20.30.5", null, false);
        assertThat(p).isEqualTo(new AddressPlan("10.20.30.5/32", "10.255.255.1/32", "10.20.30.5", "10.20.30.5/32"));
    }

    @Test
    void planForSlash31() {
        AddressPlan p = defaults().validateAndPlan("10.20.30.4/31", null, true);
        assertThat(p).isEqualTo(new AddressPlan("10.20.30.4/31", "10.20.30.4/31", null, "10.20.30.5/31"));
    }

    @Test
    void planForSubnets() {
        var s = defaults();
        assertThat(s.validateAndPlan("10.20.30.0/24", null, false))
                .isEqualTo(new AddressPlan("10.20.30.0/24", "10.20.30.1/24", null, "10.20.30.2/24"));
        assertThat(s.validateAndPlan("10.20.30.0/30", null, false))
                .isEqualTo(new AddressPlan("10.20.30.0/30", "10.20.30.1/30", null, "10.20.30.2/30"));
        assertThat(s.validateAndPlan("10.16.0.0/12", null, true).clientAddress()).isEqualTo("10.16.0.2/12");
    }

    // ---- startup validation ----

    @Test
    void badConfigFailsFast() {
        assertThatThrownBy(() -> service(List.of("10.0.0.0/33"), List.of(), List.of(), "10.255.255.1", 24))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("wgdirector.addressing.available").hasMessageContaining("10.0.0.0/33");
        assertThatThrownBy(() -> service(List.of("10.0.0.0/8"), List.of("nonsense"), List.of(), "10.255.255.1", 24))
                .hasMessageContaining("whitelist");
        assertThatThrownBy(() -> service(List.of("10.0.0.0/8"), List.of(), List.of("10.1.2.3/16"), "10.255.255.1", 24))
                .hasMessageContaining("blacklist").hasMessageContaining("10.1.0.0/16");
        assertThatThrownBy(() -> service(List.of("10.0.0.0/8"), List.of(), List.of(), "bogus", 24))
                .hasMessageContaining("ptp");
        assertThatThrownBy(() -> service(List.of("10.0.0.0/8"), List.of(), List.of(), "10.0.0.0/24", 24))
                .hasMessageContaining("single");
        assertThatThrownBy(() -> service(List.of(), List.of(), List.of(), "10.255.255.1", 24))
                .hasMessageContaining("available");
        assertThatThrownBy(() -> service(List.of("10.0.0.0/8"), List.of(), List.of(), "10.255.255.1", 40))
                .hasMessageContaining("min-user-prefix");
    }

    // ---- router checks ----

    private AddressPolicyService checking() {
        return service(List.of("10.0.0.0/8", "192.168.0.0/16"), List.of(), List.of(), "10.255.255.1", 24, true);
    }

    private void addr(String address, String comment, String network) {
        var m = new java.util.LinkedHashMap<String, String>();
        m.put("address", address);
        if (network != null) {
            m.put("network", network);
        }
        if (comment != null) {
            m.put("comment", comment);
        }
        router.menu(RouterPaths.IP_ADDRESS).add(m);
    }

    private void route(String dst, String gw) {
        router.menu("/ip/route").add(new java.util.LinkedHashMap<>(java.util.Map.of("dst-address", dst, "gateway", gw)));
    }

    @Test
    void rejectsOverlapWithForeignAddress() {
        addr("192.168.88.1/24", null, "192.168.88.0");
        var s = checking();
        assertRejected(s, "192.168.88.0/24", true, "conflicts with a network already used on the router");
        assertRejected(s, "192.168.0.0/16", true, "conflicts with a network already used");
        assertThat(s.validateAndPlan("192.168.89.0/24", null, false)).isNotNull();
    }

    @Test
    void messageDoesNotRevealRouterDetails() {
        addr("192.168.88.1/24", "secret-lan", null);
        assertThatThrownBy(() -> checking().validateAndPlan("192.168.88.0/24", null, true))
                .hasMessageNotContaining("secret-lan").hasMessageNotContaining("192.168.88.1");
    }

    @Test
    void ignoresWgdirAddresses() {
        addr("10.5.5.1/24", "WGDIR 0A1B", null);
        assertThat(checking().validateAndPlan("10.5.5.0/24", null, false)).isNotNull();
    }

    @Test
    void bareWgdirCommentIsNotManaged() {
        addr("10.5.5.1/24", "WGDIR", null);
        assertRejected(checking(), "10.5.5.0/24", false, "conflicts");
    }

    @Test
    void ptpAddressNetworks() {
        addr("172.16.0.1/32", null, "10.7.7.7");
        var s = checking();
        assertRejected(s, "10.7.7.7/32", true, "conflicts");
        assertThat(s.validateAndPlan("10.7.7.8/32", null, true)).isNotNull();
    }

    @Test
    void routeRules() {
        route("10.9.9.0/24", "10.1.1.1");
        route("0.0.0.0/0", "10.1.1.1");
        route("10.20.0.0/16", "10.1.1.1");          // broader than the request: fine
        route("10.30.1.0/24", "wgdir-0A1B");        // on a WGDIR interface: fine
        var s = checking();
        assertRejected(s, "10.9.9.0/24", true, "conflicts");
        assertRejected(s, "10.9.0.0/16", true, "conflicts");     // more-specific route inside request
        assertThat(s.validateAndPlan("10.20.5.0/24", null, false)).isNotNull();
        assertThat(s.validateAndPlan("10.30.1.0/24", null, false)).isNotNull();
        assertThat(s.validateAndPlan("10.40.0.0/24", null, false)).isNotNull();
    }

    @Test
    void failsClosedWhenRouterUnreachable() {
        router.unreachable = true;
        assertRejected(checking(), "10.40.0.0/24", true, "Cannot verify the address against the router right now");
    }

    @Test
    void routerNotConsultedWhenCheckDisabled() {
        router.unreachable = true;
        addr("10.40.0.1/24", null, null);
        assertThat(defaults().validateAndPlan("10.40.0.0/24", null, false)).isNotNull();
    }

    // ---- automatic assignment ----

    private AddressPolicyService auto(boolean checkRouter, List<String> black) {
        return service(List.of("10.0.0.0/8"), List.of(), black, "10.255.255.1", 24, checkRouter, "10.12.31.0/24", 30);
    }

    @Test
    void autoAllocationOffByDefault() {
        assertThat(defaults().autoAllocates()).isFalse();
        assertThatThrownBy(() -> defaults().allocate()).isInstanceOf(AddressRejectedException.class)
                .hasMessageContaining("not configured");
    }

    @Test
    void autoAllocatesLowestFreeSlash30() {
        var s = auto(false, List.of());
        assertThat(s.autoAllocates()).isTrue();
        assertThat(s.allocate()).isEqualTo(new AddressPlan("10.12.31.0/30", "10.12.31.1/30", null, "10.12.31.2/30"));
        addTunnel(1, "0001", "10.12.31.0/30");
        addTunnel(2, "0002", "10.12.31.8/30");
        assertThat(s.allocate().remoteCidr()).isEqualTo("10.12.31.4/30");
        addTunnel(3, "0003", "10.12.31.4/30");
        assertThat(s.allocate().remoteCidr()).isEqualTo("10.12.31.12/30");
    }

    @Test
    void autoAllocationSkipsTunnelsOverlappingThePool() {
        addTunnel(1, "0001", "10.12.31.0/29");   // e.g. created by an admin by hand
        assertThat(auto(false, List.of()).allocate().remoteCidr()).isEqualTo("10.12.31.8/30");
    }

    @Test
    void autoAllocationSkipsBlacklistedAndRouterConflicts() {
        addr("10.12.31.1/30", "manual", "10.12.31.0");   // foreign address on the router
        var s = auto(true, List.of("10.12.31.4/30"));
        assertThat(s.allocate().remoteCidr()).isEqualTo("10.12.31.8/30");
    }

    @Test
    void autoAllocationExhausted() {
        for (int i = 0; i < 64; i++) {
            addTunnel(i + 1, String.format("%04X", i + 1), "10.12.31." + (i * 4) + "/30");
        }
        assertThatThrownBy(() -> auto(false, List.of()).allocate()).isInstanceOf(AddressRejectedException.class)
                .hasMessageContaining("No free /30 left in 10.12.31.0/24");
    }

    @Test
    void autoAllocationFailsClosedWithoutRetryingEveryCandidate() {
        java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();
        FakeRouterClient failing = new FakeRouterClient() {
            @Override
            public synchronized List<java.util.Map<String, String>> print(String path) {
                reads.incrementAndGet();
                throw new ro.alacrity.wgdirector.router.RouterException("down");
            }
        };
        var props = new WgDirectorProperties(null, new WgDirectorProperties.Addressing(List.of("10.0.0.0/8"), List.of(),
                List.of(), "10.255.255.1", 24, true, "10.12.31.0/24", 30), null, null, null, null);
        var s = new AddressPolicyService(props, repo, failing);
        s.init();
        assertThatThrownBy(s::allocate).hasMessageContaining("Cannot verify the address against the router");
        assertThat(reads.get()).isEqualTo(1);
    }

    @Test
    void autoPoolMisconfigurationFailsStartup() {
        assertThatThrownBy(() -> service(List.of("10.13.0.0/16"), List.of(), List.of(), "10.255.255.1", 24, false,
                "10.12.31.0/24", 30)).isInstanceOf(IllegalStateException.class).hasMessageContaining("inside");
        assertThatThrownBy(() -> service(List.of("10.0.0.0/8"), List.of(), List.of(), "10.255.255.1", 24, false,
                "10.12.31.0/24", 16)).isInstanceOf(IllegalStateException.class).hasMessageContaining("auto-allocate-prefix");
        assertThatThrownBy(() -> service(List.of("10.0.0.0/8"), List.of(), List.of(), "10.255.255.1", 24, false,
                "10.12.31.1/24", 30)).isInstanceOf(IllegalStateException.class).hasMessageContaining("auto-allocate-pool");
    }
}
