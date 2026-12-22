package ro.alacrity.wgdirector.tunnel;

import java.time.Duration;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.Tunnel;

final class TestSupport {
    private TestSupport() {
    }

    static WgDirectorProperties props(int maxTunnels, int portMin, int portMax) {
        var router = new WgDirectorProperties.Router("127.0.0.1", 8728, false, true, null, "u", "p", null, null,
                Duration.ofSeconds(30), Duration.ofSeconds(10), Duration.ofSeconds(30), Duration.ofMinutes(10),
                "vpn.example.org", portMin, portMax, "wgdir-", 1420, false);
        return new WgDirectorProperties(
                new WgDirectorProperties.Security("groups", java.util.List.of("users"), java.util.List.of("admins"), "authentik", maxTunnels, java.util.List.of("requesters"), 2, Duration.ofHours(8)),
                null, router, null, null, null);
    }

    static Tunnel tunnel(long id, String hex, String owner) {
        Tunnel t = new Tunnel();
        t.setId(id);
        t.setHexId(hex);
        t.setName("t" + id);
        t.setOwnerSubject(owner);
        t.setOwnerUsername(owner);
        t.setRemoteCidr("10.20.30.0/24");
        t.setRouterAddress("10.20.30.1/24");
        t.setClientAddress("10.20.30.2/24");
        t.setListenPort(51820 + (int) id);
        t.setInterfaceName("wgdir-" + hex);
        var r = WireGuardKeys.generateKeyPair();
        t.setRouterPrivateKey(r.privateKey());
        t.setRouterPublicKey(r.publicKey());
        t.setClientPublicKey(WireGuardKeys.generateKeyPair().publicKey());
        return t;
    }
}
