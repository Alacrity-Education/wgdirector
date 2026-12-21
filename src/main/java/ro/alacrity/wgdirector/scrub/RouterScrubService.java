package ro.alacrity.wgdirector.scrub;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.AuditService;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.domain.TunnelRepository;
import ro.alacrity.wgdirector.router.DesiredEntries;
import ro.alacrity.wgdirector.router.RouterClient;
import ro.alacrity.wgdirector.router.RouterPaths;
import ro.alacrity.wgdirector.router.SecretAttributes;
import ro.alacrity.wgdirector.scrub.ScrubReport.Action;
import ro.alacrity.wgdirector.scrub.ScrubReport.Finding;

/**
 * Compares the router (entries commented "WGDIR XXXX") with the database, logs every divergence at WARN
 * and, unless disabled or the tunnel is pinned, corrects it.
 */
@Service
public class RouterScrubService {
    private static final Logger log = LoggerFactory.getLogger("ro.alacrity.wgdirector.scrub");
    private static final String ACTOR = "system";
    private static final Set<String> NUMERIC_KEYS = Set.of("listen-port", "mtu");
    /** Creation order; removal uses the reverse of this (ip address, peer, interface). */
    private static final List<String> MENUS =
            List.of(RouterPaths.WIREGUARD, RouterPaths.WIREGUARD_PEERS, RouterPaths.IP_ADDRESS);

    private final RouterClient router;
    private final TunnelRepository tunnels;
    private final AuditService audit;
    private final WgDirectorProperties props;
    private final AtomicBoolean running = new AtomicBoolean();

    public RouterScrubService(RouterClient router, TunnelRepository tunnels, AuditService audit,
                              WgDirectorProperties props) {
        this.router = router;
        this.tunnels = tunnels;
        this.audit = audit;
        this.props = props;
    }

    /** Runs one scrub. Never throws; a failed run is reported through {@link ScrubReport#failed()}. */
    public ScrubReport scrub() {
        Instant started = Instant.now();
        boolean correct = props.scrub().correct();
        if (!running.compareAndSet(false, true)) {
            log.warn("Router scrub already running; skipping");
            return ScrubReport.failure(started, correct, "scrub already running");
        }
        try {
            return doScrub(started, correct);
        } catch (RuntimeException e) {
            log.error("Router scrub failed: {}", e.toString());
            return ScrubReport.failure(started, correct, e.toString());
        } finally {
            running.set(false);
        }
    }

    /** menu -> hexId (null = bare "WGDIR") -> entries. */
    private record Snapshot(Map<String, Map<String, List<Map<String, String>>>> byMenu) {
        List<Map<String, String>> get(String menu, String hexId) {
            return byMenu.get(menu).getOrDefault(hexId, List.of());
        }
    }

    private ScrubReport doScrub(Instant started, boolean correct) {
        List<Finding> findings = new ArrayList<>();
        Snapshot snap = new Snapshot(new LinkedHashMap<>());
        try {
            for (String menu : MENUS) {
                snap.byMenu().put(menu, classify(menu, router.print(menu), findings));
            }
        } catch (RuntimeException e) {
            log.error("Router scrub aborted: router unreachable or unreadable: {}", e.toString());
            return ScrubReport.failure(started, correct, "router unreachable: " + e.getMessage());
        }

        List<Tunnel> all = tunnels.findAll();
        Set<String> known = all.stream().map(Tunnel::getHexId).collect(Collectors.toSet());
        for (Tunnel t : all) {
            try {
                if (t.isEnabled()) {
                    reconcile(t, snap, correct, findings);
                } else {
                    // Pinning protects only enabled tunnels' entries; a disabled tunnel must not keep any.
                    boolean clean = removeEntries(t.getHexId(), snap, correct, findings,
                            "leftover entry WGDIR " + t.getHexId() + " %s belongs to a disabled tunnel", "");
                    if (correct && clean && t.isRouterCleanupPending()) {
                        t.setRouterCleanupPending(false);
                        tunnels.save(t);
                        log.info("Router cleanup of disabled tunnel WGDIR {} confirmed by scrub", t.getHexId());
                    }
                }
            } catch (RuntimeException e) {
                failed(findings, t.getHexId(), "-", "scrub of tunnel failed: " + e);
            }
        }
        // Orphans: any id present on the router that no tunnel owns.
        Set<String> orphanIds = new TreeSet<>();
        snap.byMenu().values().forEach(m -> m.keySet().stream().filter(k -> k != null && !known.contains(k))
                .forEach(orphanIds::add));
        for (String hex : orphanIds) {
            removeEntries(hex, snap, correct, findings, "orphaned entry WGDIR " + hex + " %s", "");
        }

        ScrubReport report = new ScrubReport(started, Instant.now(), false, null, correct, all.size(),
                List.copyOf(findings));
        log.info("Router scrub finished: {} tunnels checked, {} corrected, {} diverged, {} orphans removed, "
                        + "{} ignored, {} failed", all.size(), report.count(Action.CORRECTED),
                report.count(Action.DIVERGED), report.count(Action.ORPHAN_REMOVED), report.count(Action.IGNORED),
                report.count(Action.FAILED));
        return report;
    }

    /** Groups entries by hex id; reports and drops comments we cannot attribute. */
    private Map<String, List<Map<String, String>>> classify(String menu, List<Map<String, String>> entries,
                                                            List<Finding> findings) {
        Map<String, List<Map<String, String>>> out = new LinkedHashMap<>();
        for (Map<String, String> e : entries) {
            String comment = e.get("comment");
            if (comment == null || !comment.startsWith(RouterPaths.COMMENT_PREFIX)) {
                continue;
            }
            Matcher m = RouterPaths.COMMENT_PATTERN.matcher(comment);
            if (!m.matches()) {
                ignored(findings, null, menu, "unrecognised WGDIR comment '" + sanitize(comment) + "' in " + menu
                        + " (left alone)");
            } else if (m.group(1) == null) {
                ignored(findings, null, menu, "entry with bare WGDIR comment in " + menu
                        + " cannot be attributed to a tunnel (left alone)");
            } else {
                out.computeIfAbsent(m.group(1), k -> new ArrayList<>()).add(e);
            }
        }
        return out;
    }

    private void reconcile(Tunnel t, Snapshot snap, boolean correct, List<Finding> findings) {
        String hex = t.getHexId();
        boolean fix = correct && !t.isPinned();
        DesiredEntries d = DesiredEntries.of(t, props.router().mtu());
        Map<String, Map<String, String>> desired = Map.of(RouterPaths.WIREGUARD, d.wireguardInterface(),
                RouterPaths.WIREGUARD_PEERS, d.peer(), RouterPaths.IP_ADDRESS, d.ipAddress());
        for (String menu : MENUS) {
            Map<String, String> want = desired.get(menu);
            List<Map<String, String>> found = snap.get(menu, hex);
            if (found.isEmpty()) {
                String msg = "entry WGDIR " + hex + " " + menu + " is missing";
                log.warn(msg);
                attempt(findings, hex, menu, fix, msg + " - recreated", msg + " and is not recreated",
                        () -> router.add(menu, want));
                continue;
            }
            Map<String, String> entry = found.get(0);
            for (Map<String, String> dup : found.subList(1, found.size())) {
                String msg = "duplicate entry WGDIR " + hex + " in " + menu + " (" + dup.get(".id") + ")";
                log.warn(msg);
                attempt(findings, hex, menu, fix, msg + " - removed", msg + " and is not removed",
                        () -> router.remove(menu, dup.get(".id")));
            }
            Map<String, String> diffs = new LinkedHashMap<>();   // attr -> expected
            List<String> descr = new ArrayList<>();
            for (Map.Entry<String, String> w : want.entrySet()) {
                String actual = entry.get(w.getKey());
                if (actual == null) {
                    continue;   // router did not return it: nothing to compare
                }
                boolean same = SecretAttributes.isSecret(w.getKey())
                        ? SecretAttributes.matches(w.getKey(), w.getValue(), entry)
                        : equal(w.getKey(), w.getValue(), actual);
                if (!same) {
                    diffs.put(w.getKey(), w.getValue());
                    descr.add(describe(w.getKey(), w.getValue(), actual));
                }
            }
            String disabled = entry.get("disabled");
            if (disabled != null && bool(disabled)) {
                diffs.put("disabled", "false");
                descr.add(describe("disabled", "false", disabled));
            }
            if (diffs.isEmpty()) {
                continue;
            }
            String base = "entry WGDIR " + hex + " has been manually modified (" + String.join(", ", descr) + ")";
            log.warn(base + (fix ? " - corrected" : " and is not overwritten"));
            // log line above is emitted before the attempt; the attempt reports failures itself
            attemptQuiet(findings, hex, menu, fix, base + " - corrected", base + " and is not overwritten",
                    () -> router.set(menu, entry.get(".id"), diffs));
        }
    }

    /**
     * Removes every entry of hexId in all menus (ip, peer, interface order).
     *
     * @return true when nothing is left on the router for this id (all removals succeeded, none skipped)
     */
    private boolean removeEntries(String hex, Snapshot snap, boolean fix, List<Finding> findings, String template,
                               String suffix) {
        boolean clean = true;
        for (int i = MENUS.size() - 1; i >= 0; i--) {
            String menu = MENUS.get(i);
            for (Map<String, String> e : snap.get(menu, hex)) {
                String what = String.format(template, "in " + menu + " (" + e.get(".id") + ")") + suffix;
                log.warn(what + (fix ? " - removing" : " - not removed"));
                clean &= attemptQuiet(findings, hex, menu, fix, what + " - removed", what + " - not removed",
                        () -> router.remove(menu, e.get(".id")), Action.ORPHAN_REMOVED);
            }
        }
        return clean;
    }

    private void attempt(List<Finding> findings, String hex, String menu, boolean fix, String okMsg,
                         String skipMsg, Runnable op) {
        attemptQuiet(findings, hex, menu, fix, okMsg, skipMsg, op);
    }

    private void attemptQuiet(List<Finding> findings, String hex, String menu, boolean fix, String okMsg,
                              String skipMsg, Runnable op) {
        attemptQuiet(findings, hex, menu, fix, okMsg, skipMsg, op, Action.CORRECTED);
    }

    /** @return true when the operation was performed successfully */
    private boolean attemptQuiet(List<Finding> findings, String hex, String menu, boolean fix, String okMsg,
                                 String skipMsg, Runnable op, Action okAction) {
        if (!fix) {
            findings.add(new Finding(Action.DIVERGED, hex, menu, skipMsg));
            audit("SCRUB_DIVERGED", hex, skipMsg);
            return false;
        }
        try {
            op.run();
        } catch (RuntimeException e) {
            failed(findings, hex, menu, okMsg + " FAILED: " + e.getMessage());
            return false;
        }
        findings.add(new Finding(okAction, hex, menu, okMsg));
        audit(okAction == Action.ORPHAN_REMOVED ? "SCRUB_ORPHAN_REMOVED" : "SCRUB_CORRECTED", hex, okMsg);
        return true;
    }

    private void failed(List<Finding> findings, String hex, String menu, String msg) {
        log.error("Router scrub: {} (tunnel {})", msg, hex);
        findings.add(new Finding(Action.FAILED, hex, menu, msg));
    }

    private void ignored(List<Finding> findings, String hex, String menu, String msg) {
        log.warn(msg);
        findings.add(new Finding(Action.IGNORED, hex, menu, msg));
    }

    private void audit(String action, String hex, String details) {
        try {
            audit.record(ACTOR, action, hex, details);
        } catch (RuntimeException e) {
            log.error("Could not record audit event {} for {}: {}", action, hex, e.toString());
        }
    }

    // ---- comparison helpers -------------------------------------------------------------------

    private static String describe(String key, String expected, String found) {
        if (SecretAttributes.isSecret(key)) {
            return key + ": expected '<redacted>', found '<redacted>'";
        }
        return key + ": expected '" + sanitize(expected) + "', found '" + sanitize(found) + "'";
    }

    private static String sanitize(String s) {
        return s.replaceAll("[\\r\\n\\p{Cntrl}]", "?");
    }

    static boolean equal(String key, String expected, String actual) {
        return normalise(key, expected).equals(normalise(key, actual));
    }

    private static String normalise(String key, String v) {
        String s = v.trim();
        if ("disabled".equals(key)) {
            return Boolean.toString(bool(s));
        }
        if ("allowed-address".equals(key)) {
            return Arrays.stream(s.split(",")).map(String::trim).filter(x -> !x.isEmpty())
                    .collect(Collectors.toCollection(TreeSet::new)).toString();
        }
        if (NUMERIC_KEYS.contains(key)) {
            try {
                return Long.toString(Long.parseLong(s));
            } catch (NumberFormatException e) {
                return s;
            }
        }
        return s;
    }

    private static boolean bool(String s) {
        String t = s.trim();
        return t.equalsIgnoreCase("true") || t.equalsIgnoreCase("yes");
    }
}
