package ro.alacrity.wgdirector.clientconfig;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.springframework.stereotype.Service;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.WriterException;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.Tunnel;

/** Renders wg-quick, systemd-networkd and QR representations of a tunnel's client side. */
@Service
public class DefaultClientConfigService implements ClientConfigService {

    static final String KEY_PLACEHOLDER = "<your private key>";
    private static final int QR_SIZE = 400;
    private static final int QR_MARGIN = 2;

    private final WgDirectorProperties props;

    public DefaultClientConfigService(WgDirectorProperties props) {
        this.props = props;
    }

    /** Safe file base name without extension, e.g. "wgdir-0a1b". */
    public String fileBaseName(Tunnel tunnel) {
        return "wgdir-" + hex(tunnel);
    }

    @Override
    public String wgQuick(Tunnel t) {
        StringBuilder sb = new StringBuilder();
        sb.append(header(t));
        sb.append("[Interface]\n");
        if (t.getClientPrivateKey() == null) {
            sb.append("# This tunnel was created with your own public key; insert your private key below.\n");
            sb.append("PrivateKey = ").append(KEY_PLACEHOLDER).append('\n');
        } else {
            sb.append("PrivateKey = ").append(t.getClientPrivateKey()).append('\n');
        }
        sb.append("Address = ").append(t.getClientAddress()).append('\n');
        List<String> dns = dns();
        if (!dns.isEmpty()) {
            sb.append("DNS = ").append(String.join(", ", dns)).append('\n');
        }
        sb.append("MTU = ").append(props.router().mtu()).append('\n');
        sb.append("\n[Peer]\n");
        sb.append("PublicKey = ").append(t.getRouterPublicKey()).append('\n');
        if (notBlank(t.getPresharedKey())) {
            sb.append("PresharedKey = ").append(t.getPresharedKey()).append('\n');
        }
        sb.append("AllowedIPs = ").append(String.join(", ", allowedIps(t))).append('\n');
        sb.append("Endpoint = ").append(endpoint(t)).append('\n');
        if (props.client().persistentKeepalive() > 0) {
            sb.append("PersistentKeepalive = ").append(props.client().persistentKeepalive()).append('\n');
        }
        return sb.toString();
    }

    @Override
    public String networkdNetdev(Tunnel t) {
        StringBuilder sb = new StringBuilder();
        sb.append(header(t));
        sb.append("# Save as /etc/systemd/network/").append(fileBaseName(t)).append(".netdev\n");
        sb.append("# It contains the private key: chmod 0640 and chown root:systemd-network.\n");
        sb.append("# (systemd also supports PrivateKeyFile= to keep the key in a separate file.)\n");
        sb.append("[NetDev]\n");
        sb.append("Name=").append(ifName(t)).append('\n');
        sb.append("Kind=wireguard\n");
        sb.append("MTUBytes=").append(props.router().mtu()).append("\n\n");
        sb.append("[WireGuard]\n");
        sb.append("PrivateKey=")
                .append(t.getClientPrivateKey() == null ? KEY_PLACEHOLDER : t.getClientPrivateKey()).append("\n\n");
        sb.append("[WireGuardPeer]\n");
        sb.append("PublicKey=").append(t.getRouterPublicKey()).append('\n');
        if (notBlank(t.getPresharedKey())) {
            sb.append("PresharedKey=").append(t.getPresharedKey()).append('\n');
        }
        sb.append("AllowedIPs=").append(String.join(",", allowedIps(t))).append('\n');
        sb.append("Endpoint=").append(endpoint(t)).append('\n');
        if (props.client().persistentKeepalive() > 0) {
            sb.append("PersistentKeepalive=").append(props.client().persistentKeepalive()).append('\n');
        }
        return sb.toString();
    }

    @Override
    public String networkdNetwork(Tunnel t) {
        StringBuilder sb = new StringBuilder();
        sb.append(header(t));
        sb.append("# Save as /etc/systemd/network/").append(fileBaseName(t)).append(".network\n");
        sb.append("[Match]\n");
        sb.append("Name=").append(ifName(t)).append("\n\n");
        sb.append("[Network]\n");
        sb.append("Address=").append(t.getClientAddress()).append('\n');
        for (String d : dns()) {
            sb.append("DNS=").append(d).append('\n');
        }
        for (String ip : allowedIps(t)) {
            sb.append("\n[Route]\nDestination=").append(ip).append('\n');
        }
        return sb.toString();
    }

    @Override
    public byte[] qrPng(Tunnel t) {
        try {
            BitMatrix matrix = new QRCodeWriter().encode(wgQuick(t), BarcodeFormat.QR_CODE, QR_SIZE, QR_SIZE,
                    Map.of(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M,
                            EncodeHintType.MARGIN, QR_MARGIN,
                            EncodeHintType.CHARACTER_SET, "UTF-8"));
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            MatrixToImageWriter.writeToStream(matrix, "PNG", out);
            return out.toByteArray();
        } catch (WriterException e) {
            throw new IllegalStateException("Could not render QR code", e);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    // ---- helpers ----

    private String header(Tunnel t) {
        return "# WGDirector tunnel " + sanitize(t.getName()) + " (WGDIR " + t.getHexId() + ")\n";
    }

    /** Strips CR/LF and any non-printable characters so a name can never break out of a comment line. */
    static String sanitize(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        s.codePoints().filter(cp -> !Character.isISOControl(cp) && !Character.isIdentifierIgnorable(cp)
                && Character.getType(cp) != Character.LINE_SEPARATOR
                && Character.getType(cp) != Character.PARAGRAPH_SEPARATOR
                && Character.getType(cp) != Character.UNASSIGNED
                && Character.getType(cp) != Character.PRIVATE_USE
                && Character.getType(cp) != Character.SURROGATE)
                .forEach(sb::appendCodePoint);
        return sb.toString().trim();
    }

    private static String hex(Tunnel t) {
        String h = t.getHexId() == null ? "" : t.getHexId().toLowerCase(Locale.ROOT).replaceAll("[^0-9a-f]", "");
        return h;
    }

    private String ifName(Tunnel t) {
        return "wg-" + hex(t);
    }

    private List<String> dns() {
        return props.client().dns().stream().filter(DefaultClientConfigService::notBlank).map(String::trim).toList();
    }

    private static boolean notBlank(String s) {
        return s != null && !s.isBlank();
    }

    private String endpoint(Tunnel t) {
        String host = props.router().endpointHost().trim();
        if (host.contains(":") && !host.startsWith("[")) {
            host = "[" + host + "]";
        }
        return host + ":" + t.getListenPort();
    }

    private List<String> allowedIps(Tunnel t) {
        List<String> all = new ArrayList<>(props.client().allowedIps());
        String routerAddr = t.getRouterAddress();
        if (routerAddr != null) {
            int slash = routerAddr.indexOf('/');
            String host = slash >= 0 ? routerAddr.substring(0, slash) : routerAddr;
            Cidr c = Cidr.parse(host);
            if (c != null) {
                all.add(host + (host.contains(":") ? "/128" : "/32"));
            }
        }
        return Cidr.dedupe(all);
    }
}
