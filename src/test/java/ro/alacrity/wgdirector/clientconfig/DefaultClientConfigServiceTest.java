package ro.alacrity.wgdirector.clientconfig;

import static org.assertj.core.api.Assertions.assertThat;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.util.List;

import javax.imageio.ImageIO;

import org.junit.jupiter.api.Test;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.client.j2se.BufferedImageLuminanceSource;
import com.google.zxing.common.HybridBinarizer;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.Tunnel;

class DefaultClientConfigServiceTest {

    private static final String PRIV = "cHJpdmF0ZUtleVByaXZhdGVLZXlQcml2YXRlS2V5MTI=";

    private static Tunnel tunnel() {
        Tunnel t = new Tunnel();
        t.setHexId("0A1B");
        t.setName("Laptop");
        t.setClientAddress("10.20.30.2/24");
        t.setRouterAddress("10.20.30.1/24");
        t.setListenPort(51830);
        t.setRouterPublicKey("ROUTERPUB=");
        t.setClientPrivateKey(PRIV);
        t.setClientPublicKey("CLIENTPUB=");
        return t;
    }

    private static DefaultClientConfigService service(List<String> allowed, List<String> dns, String host, int keepalive) {
        WgDirectorProperties p = new WgDirectorProperties(null, null,
                new WgDirectorProperties.Router("127.0.0.1", 8728, false, true, null, null, null, null, null,
                        null, null, null, null, host, 51820, 52819, "wgdir-", 1420, false),
                new WgDirectorProperties.Client(allowed, dns, keepalive), null, null);
        return new DefaultClientConfigService(p);
    }

    @Test
    void wgQuickGolden() {
        var s = service(List.of("192.168.0.0/16"), List.of("1.1.1.1", "9.9.9.9"), "vpn.example.org", 25);
        Tunnel t = tunnel();
        t.setPresharedKey("PSK=");
        assertThat(s.wgQuick(t)).isEqualTo("""
                # WGDirector tunnel Laptop (WGDIR 0A1B)
                [Interface]
                PrivateKey = %s
                Address = 10.20.30.2/24
                DNS = 1.1.1.1, 9.9.9.9
                MTU = 1420

                [Peer]
                PublicKey = ROUTERPUB=
                PresharedKey = PSK=
                AllowedIPs = 192.168.0.0/16, 10.20.30.1/32
                Endpoint = vpn.example.org:51830
                PersistentKeepalive = 25
                """.formatted(PRIV));
    }

    @Test
    void placeholderWhenNoPrivateKey() {
        var s = service(List.of("10.0.0.0/8"), List.of(), "vpn.example.org", 0);
        Tunnel t = tunnel();
        t.setClientPrivateKey(null);
        String conf = s.wgQuick(t);
        assertThat(conf).contains("PrivateKey = <your private key>").doesNotContain("DNS =")
                .doesNotContain("PersistentKeepalive").doesNotContain("PresharedKey");
    }

    @Test
    void allowedIpsDedupeAndIpv6Endpoint() {
        var s = service(List.of("10.0.0.0/8", "10.1.0.0/16", "10.0.0.0/8", "192.168.1.0/24"), List.of(),
                "2001:db8::1", 25);
        Tunnel t = tunnel();
        t.setRouterAddress("10.255.255.1/32");
        String conf = s.wgQuick(t);
        assertThat(conf).contains("AllowedIPs = 10.0.0.0/8, 192.168.1.0/24\n");
        assertThat(conf).contains("Endpoint = [2001:db8::1]:51830");
    }

    @Test
    void routerAddressOutsideAllowedIsAdded() {
        var s = service(List.of("10.0.0.0/8"), List.of(), "h", 25);
        Tunnel t = tunnel();
        t.setRouterAddress("172.16.0.1/24");
        assertThat(s.wgQuick(t)).contains("AllowedIPs = 10.0.0.0/8, 172.16.0.1/32");
    }

    @Test
    void nameIsSanitized() {
        var s = service(List.of("10.0.0.0/8"), List.of(), "h", 25);
        Tunnel t = tunnel();
        t.setName("evil\r\n[Peer]\u0000x");
        String first = s.wgQuick(t).lines().findFirst().orElseThrow();
        assertThat(first).isEqualTo("# WGDirector tunnel evil[Peer]x (WGDIR 0A1B)");
        assertThat(s.wgQuick(t).lines().filter(l -> l.startsWith("[Peer]"))).hasSize(1);
    }

    @Test
    void networkd() {
        var s = service(List.of("192.168.0.0/16"), List.of("1.1.1.1"), "vpn.example.org", 25);
        Tunnel t = tunnel();
        String netdev = s.networkdNetdev(t);
        assertThat(netdev).contains("chmod 0640", "[NetDev]\nName=wg-0a1b\nKind=wireguard\nMTUBytes=1420",
                "[WireGuard]\nPrivateKey=" + PRIV, "[WireGuardPeer]\nPublicKey=ROUTERPUB=",
                "AllowedIPs=192.168.0.0/16,10.20.30.1/32", "Endpoint=vpn.example.org:51830",
                "PersistentKeepalive=25");
        String network = s.networkdNetwork(t);
        assertThat(network).contains("[Match]\nName=wg-0a1b", "Address=10.20.30.2/24", "DNS=1.1.1.1",
                "[Route]\nDestination=192.168.0.0/16", "[Route]\nDestination=10.20.30.1/32");
        assertThat(s.fileBaseName(t)).isEqualTo("wgdir-0a1b");
    }

    @Test
    void qrDecodesToWgQuick() throws Exception {
        var s = service(List.of("10.0.0.0/8"), List.of("1.1.1.1"), "vpn.example.org", 25);
        Tunnel t = tunnel();
        byte[] png = s.qrPng(t);
        BufferedImage img = ImageIO.read(new ByteArrayInputStream(png));
        var result = new MultiFormatReader().decode(
                new BinaryBitmap(new HybridBinarizer(new BufferedImageLuminanceSource(img))));
        assertThat(result.getText()).isEqualTo(s.wgQuick(t));
        t.setClientPrivateKey(null);
        assertThat(s.qrPng(t)).isNotEmpty();
    }
}
