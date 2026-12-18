package ro.alacrity.wgdirector.tunnel;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.router.DesiredEntries;
import ro.alacrity.wgdirector.router.RouterClient;
import ro.alacrity.wgdirector.router.RouterException;
import ro.alacrity.wgdirector.router.RouterPaths;

/** RouterProvisioner for MikroTik RouterOS. Entries are located by their "WGDIR xxxx" comment. Never logs keys. */
@Service
public class MikrotikRouterProvisioner implements RouterProvisioner {
    private static final Logger log = LoggerFactory.getLogger(MikrotikRouterProvisioner.class);
    /** Secrets that the router may not echo back on print; never compared. */
    private static final Set<String> SECRET_ATTRIBUTES = Set.of("private-key", "preshared-key");

    private final RouterClient router;
    private final WgDirectorProperties props;

    public MikrotikRouterProvisioner(RouterClient router, WgDirectorProperties props) {
        this.router = router;
        this.props = props;
    }

    @Override
    public void provision(Tunnel tunnel) {
        DesiredEntries desired = DesiredEntries.of(tunnel, props.router().mtu());
        String comment = tunnel.routerComment();
        try {
            ensure(RouterPaths.WIREGUARD, comment, desired.wireguardInterface());
            ensure(RouterPaths.WIREGUARD_PEERS, comment, desired.peer());
            ensure(RouterPaths.IP_ADDRESS, comment, desired.ipAddress());
        } catch (RouterException e) {
            log.error("Provisioning of {} failed ({}); rolling back by comment", comment, e.getMessage());
            // Roll back by comment, not by recorded ids: an add that timed out may still have succeeded on the router.
            List<String> rollbackErrors = removeAllByComment(comment);
            if (!rollbackErrors.isEmpty()) {
                log.error("Rollback of {} incomplete: {}", comment, rollbackErrors);
            }
            throw new RouterOperationException(comment, "Router error: " + e.getMessage(), e);
        }
        log.info("Provisioned {} (interface {})", comment, tunnel.getInterfaceName());
    }

    private void ensure(String path, String comment, Map<String, String> desired) {
        List<Map<String, String>> existing = router.print(path, Map.of("comment", comment));
        if (existing.isEmpty()) {
            router.add(path, desired);
            log.info("Added {} entry for {}", path, comment);
            return;
        }
        Map<String, String> keep = existing.get(0);
        for (int i = 1; i < existing.size(); i++) {
            router.remove(path, existing.get(i).get(".id"));
            log.warn("Removed duplicate {} entry for {}", path, comment);
        }
        Map<String, String> diff = new LinkedHashMap<>();
        desired.forEach((k, v) -> {
            String actual = keep.get(k);
            if (actual == null ? !SECRET_ATTRIBUTES.contains(k) : !actual.equals(v)) {
                diff.put(k, v);
            }
        });
        if (!diff.isEmpty()) {
            router.set(path, keep.get(".id"), diff);
            log.info("Updated {} entry for {} (attributes {})", path, comment, diff.keySet());
        }
    }

    @Override
    public void deprovision(Tunnel tunnel) {
        String comment = tunnel.routerComment();
        List<String> errors = removeAllByComment(comment);
        if (!errors.isEmpty()) {
            throw new RouterOperationException(comment, "Router error: " + String.join("; ", errors), null);
        }
    }

    /** Removes every entry carrying the comment from all three menus; returns the errors (never throws RouterException). */
    private List<String> removeAllByComment(String comment) {
        List<String> errors = new ArrayList<>();
        for (String path : List.of(RouterPaths.IP_ADDRESS, RouterPaths.WIREGUARD_PEERS, RouterPaths.WIREGUARD)) {
            try {
                for (Map<String, String> item : router.print(path, Map.of("comment", comment))) {
                    router.remove(path, item.get(".id"));
                    log.info("Removed {} entry for {}", path, comment);
                }
            } catch (RouterException e) {
                log.error("Failed to remove {} for {}: {}", path, comment, e.getMessage());
                errors.add(e.getMessage());
            }
        }
        return errors;
    }
}
