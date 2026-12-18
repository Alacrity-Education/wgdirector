package ro.alacrity.wgdirector.router;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ro.alacrity.wgdirector.domain.Tunnel;

/**
 * The exact router state an enabled tunnel must have. Single source of truth used both by
 * provisioning (create) and by the nightly scrub (compare). Maps contain only the attributes
 * we manage; anything else on the router entry is ignored when comparing.
 */
public record DesiredEntries(Map<String, String> wireguardInterface,
                             Map<String, String> peer,
                             Map<String, String> ipAddress) {

    public static DesiredEntries of(Tunnel t, int mtu) {
        String comment = t.routerComment();

        Map<String, String> iface = new LinkedHashMap<>();
        iface.put("name", t.getInterfaceName());
        iface.put("listen-port", Integer.toString(t.getListenPort()));
        iface.put("private-key", t.getRouterPrivateKey());
        iface.put("mtu", Integer.toString(mtu));
        iface.put("comment", comment);

        Map<String, String> peer = new LinkedHashMap<>();
        peer.put("interface", t.getInterfaceName());
        peer.put("public-key", t.getClientPublicKey());
        peer.put("allowed-address", allowedAddress(t));
        if (t.getPresharedKey() != null && !t.getPresharedKey().isBlank()) {
            peer.put("preshared-key", t.getPresharedKey());
        }
        peer.put("comment", comment);

        Map<String, String> addr = new LinkedHashMap<>();
        addr.put("address", t.getRouterAddress());
        if (t.getRouterNetwork() != null && !t.getRouterNetwork().isBlank()) {
            addr.put("network", t.getRouterNetwork());
        }
        addr.put("interface", t.getInterfaceName());
        addr.put("comment", comment);

        return new DesiredEntries(Map.copyOf(iface), Map.copyOf(peer), Map.copyOf(addr));
    }

    /** Peer allowed-address: the remote network (which always contains the client address). */
    static String allowedAddress(Tunnel t) {
        return String.join(",", List.of(t.getRemoteCidr()));
    }
}
