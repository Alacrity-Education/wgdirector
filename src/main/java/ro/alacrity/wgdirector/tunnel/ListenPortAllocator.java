package ro.alacrity.wgdirector.tunnel;

import java.util.HashSet;
import java.util.Set;

import org.springframework.stereotype.Component;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.domain.TunnelRepository;

/** Lowest free WireGuard listen port in the configured range. */
@Component
public class ListenPortAllocator {
    private final TunnelRepository tunnels;
    private final WgDirectorProperties props;
    private final ro.alacrity.wgdirector.router.RouterClient router;

    public ListenPortAllocator(TunnelRepository tunnels, WgDirectorProperties props,
                               ro.alacrity.wgdirector.router.RouterClient router) {
        this.tunnels = tunnels;
        this.props = props;
        this.router = router;
    }

    /**
     * Lowest port in the configured range that is neither reserved by a tunnel in the database nor
     * already used by any WireGuard interface on the router (managed or not). Fails closed when the
     * router cannot be read.
     */
    public int allocate() {
        Set<Integer> used = new HashSet<>();
        for (Tunnel t : tunnels.findAll()) {
            used.add(t.getListenPort());
        }
        try {
            for (var iface : router.print(ro.alacrity.wgdirector.router.RouterPaths.WIREGUARD)) {
                String port = iface.get("listen-port");
                if (port != null && port.matches("\\d{1,5}")) {
                    used.add(Integer.parseInt(port));
                }
            }
        } catch (ro.alacrity.wgdirector.router.RouterException e) {
            throw new TunnelOperationException("Cannot reach the router to allocate a listen port, try again later", e);
        }
        for (int p = props.router().listenPortMin(); p <= props.router().listenPortMax(); p++) {
            if (!used.contains(p)) {
                return p;
            }
        }
        throw new TunnelOperationException("No free listen port");
    }
}
