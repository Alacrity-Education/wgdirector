package ro.alacrity.wgdirector.tunnel;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.router.FakeRouterClient;
import ro.alacrity.wgdirector.router.RouterPaths;

class MikrotikRouterProvisionerTest {
    FakeRouterClient router;
    MikrotikRouterProvisioner provisioner;
    Tunnel tunnel;

    @BeforeEach
    void setUp() {
        router = new FakeRouterClient();
        provisioner = new MikrotikRouterProvisioner(router, TestSupport.props(10, 51820, 51830));
        tunnel = TestSupport.tunnel(1, "0A1B", "alice");
    }

    @Test
    void createsAllThreeEntries() {
        provisioner.provision(tunnel);
        assertThat(router.menu(RouterPaths.WIREGUARD)).hasSize(1);
        assertThat(router.menu(RouterPaths.WIREGUARD).get(0))
                .containsEntry("name", "wgdir-0A1B").containsEntry("comment", "WGDIR 0A1B")
                .containsEntry("listen-port", String.valueOf(tunnel.getListenPort()));
        assertThat(router.menu(RouterPaths.WIREGUARD_PEERS)).hasSize(1);
        assertThat(router.menu(RouterPaths.IP_ADDRESS)).hasSize(1);
        assertThat(router.menu(RouterPaths.IP_ADDRESS).get(0)).containsEntry("address", "10.20.30.1/24");
    }

    @Test
    void reprovisionIsIdempotentAndFixesDrift() {
        provisioner.provision(tunnel);
        String id = router.menu(RouterPaths.WIREGUARD).get(0).get(".id");
        router.menu(RouterPaths.WIREGUARD).get(0).put("listen-port", "9999");
        provisioner.provision(tunnel);
        assertThat(router.menu(RouterPaths.WIREGUARD)).hasSize(1);
        assertThat(router.menu(RouterPaths.WIREGUARD_PEERS)).hasSize(1);
        assertThat(router.menu(RouterPaths.IP_ADDRESS)).hasSize(1);
        assertThat(router.menu(RouterPaths.WIREGUARD).get(0))
                .containsEntry(".id", id).containsEntry("listen-port", String.valueOf(tunnel.getListenPort()));
    }

    @Test
    void maskedSecretsAreNotRewrittenWhenPublicKeyMatches() {
        java.util.List<String> setKeys = new java.util.ArrayList<>();
        FakeRouterClient recording = new FakeRouterClient() {
            @Override
            public synchronized void set(String path, String id, Map<String, String> attributes) {
                setKeys.addAll(attributes.keySet());
                super.set(path, id, attributes);
            }
        };
        MikrotikRouterProvisioner p = new MikrotikRouterProvisioner(recording, TestSupport.props(10, 51820, 51830));
        p.provision(tunnel);
        recording.maskSecrets = true;   // RouterOS user without the "sensitive" policy
        p.provision(tunnel);
        assertThat(setKeys).isEmpty();
    }

    @Test
    void maskedPrivateKeyWithWrongPublicKeyIsRewritten() {
        var kp = WireGuardKeys.generateKeyPair();
        tunnel.setRouterPrivateKey(kp.privateKey());
        provisioner.provision(tunnel);
        router.menu(RouterPaths.WIREGUARD).get(0).put("private-key", WireGuardKeys.generateKeyPair().privateKey());
        router.maskSecrets = true;
        provisioner.provision(tunnel);
        router.maskSecrets = false;
        assertThat(router.menu(RouterPaths.WIREGUARD).get(0)).containsEntry("private-key", kp.privateKey());
    }

    @Test
    void rollsBackOnFailure() {
        router.failOnAdd = RouterPaths.IP_ADDRESS;
        assertThatThrownBy(() -> provisioner.provision(tunnel))
                .isInstanceOf(RouterOperationException.class)
                .hasMessageContaining("WGDIR 0A1B").hasMessageNotContaining("simulated")
                .satisfies(e -> assertThat(((RouterOperationException) e).getDetail()).contains("simulated"));
        assertThat(router.menu(RouterPaths.WIREGUARD)).isEmpty();
        assertThat(router.menu(RouterPaths.WIREGUARD_PEERS)).isEmpty();
        assertThat(router.menu(RouterPaths.IP_ADDRESS)).isEmpty();
    }

    @Test
    void rollbackRemovesEntriesByCommentEvenIfNotRecorded() {
        // An entry for this tunnel that the failed provision never "created" itself (e.g. an add that timed out).
        router.add(RouterPaths.WIREGUARD_PEERS, new LinkedHashMap<>(Map.of("comment", "WGDIR 0A1B")));
        router.add(RouterPaths.WIREGUARD_PEERS, new LinkedHashMap<>(Map.of("comment", "WGDIR FFFF")));
        router.failOnAdd = RouterPaths.IP_ADDRESS;
        assertThatThrownBy(() -> provisioner.provision(tunnel)).isInstanceOf(RouterOperationException.class);
        assertThat(router.menu(RouterPaths.WIREGUARD)).isEmpty();
        assertThat(router.menu(RouterPaths.WIREGUARD_PEERS)).hasSize(1);
        assertThat(router.menu(RouterPaths.WIREGUARD_PEERS).get(0)).containsEntry("comment", "WGDIR FFFF");
    }

    @Test
    void deprovisionRemovesAllButOthers() {
        provisioner.provision(tunnel);
        Map<String, String> other = new LinkedHashMap<>(Map.of("comment", "WGDIR FFFF", "address", "1.2.3.4/24"));
        router.add(RouterPaths.IP_ADDRESS, other);
        provisioner.deprovision(tunnel);
        assertThat(router.menu(RouterPaths.WIREGUARD)).isEmpty();
        assertThat(router.menu(RouterPaths.WIREGUARD_PEERS)).isEmpty();
        assertThat(router.menu(RouterPaths.IP_ADDRESS)).hasSize(1);
        provisioner.deprovision(tunnel); // missing entries are fine
    }

    @Test
    void deprovisionFailureThrowsAfterTryingAll() {
        provisioner.provision(tunnel);
        router.unreachable = true;
        assertThatThrownBy(() -> provisioner.deprovision(tunnel)).isInstanceOf(TunnelOperationException.class);
    }

    @Test
    void duplicatesAreCleanedUp() {
        provisioner.provision(tunnel);
        Map<String, String> copy = new LinkedHashMap<>(router.menu(RouterPaths.WIREGUARD_PEERS).get(0));
        copy.remove(".id");
        router.add(RouterPaths.WIREGUARD_PEERS, copy);
        assertThat(router.menu(RouterPaths.WIREGUARD_PEERS)).hasSize(2);
        provisioner.provision(tunnel);
        assertThat(router.menu(RouterPaths.WIREGUARD_PEERS)).hasSize(1);
    }
}
