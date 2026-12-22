package ro.alacrity.wgdirector.address;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import jakarta.annotation.PostConstruct;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.domain.TunnelRepository;
import ro.alacrity.wgdirector.router.RouterClient;
import ro.alacrity.wgdirector.router.RouterException;
import ro.alacrity.wgdirector.router.RouterPaths;

/**
 * Default {@link AddressPolicy}: validates requested networks against the configured
 * available/whitelist/blacklist classes, existing tunnels and the router's ptp address.
 */
@Service
public class AddressPolicyService implements AddressPolicy {

    private static final Logger log = LoggerFactory.getLogger(AddressPolicyService.class);

    /** Ranges that are never valid tunnel networks. */
    private static final List<Ipv4Cidr> RESERVED = List.of(
            Ipv4Cidr.parse("0.0.0.0/8"),
            Ipv4Cidr.parse("127.0.0.0/8"),
            Ipv4Cidr.parse("169.254.0.0/16"),
            Ipv4Cidr.parse("224.0.0.0/3")); // multicast 224/4, reserved 240/4 and broadcast

    private final WgDirectorProperties.Addressing config;
    private final String interfacePrefix;
    private final TunnelRepository tunnels;
    private final RouterClient router;

    private List<Ipv4Cidr> available = List.of();
    private List<Ipv4Cidr> whitelist = List.of();
    private List<Ipv4Cidr> blacklist = List.of();
    private Ipv4Cidr ptp;
    private Ipv4Cidr autoPool;   // null = automatic assignment off

    public AddressPolicyService(WgDirectorProperties properties, TunnelRepository tunnels, RouterClient router) {
        this.config = properties.addressing();
        this.interfacePrefix = properties.router() == null || properties.router().interfacePrefix() == null
                ? "wgdir-" : properties.router().interfacePrefix();
        this.tunnels = tunnels;
        this.router = router;
    }

    /** Parse and validate configuration eagerly so misconfiguration fails the startup. */
    @PostConstruct
    void init() {
        available = parseList("wgdirector.addressing.available", config.available());
        whitelist = parseList("wgdirector.addressing.whitelist", config.whitelist());
        blacklist = parseList("wgdirector.addressing.blacklist", config.blacklist());
        if (available.isEmpty()) {
            throw new IllegalStateException("wgdirector.addressing.available must contain at least one network");
        }
        try {
            ptp = Ipv4Cidr.parse(Objects.requireNonNullElse(config.ptpRouterAddress(), ""));
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("Invalid wgdirector.addressing.ptp-router-address '"
                    + config.ptpRouterAddress() + "': " + e.getMessage(), e);
        }
        if (ptp.prefix() != 32) {
            throw new IllegalStateException("wgdirector.addressing.ptp-router-address must be a single IPv4 address");
        }
        if (config.minUserPrefix() < 0 || config.minUserPrefix() > 32) {
            throw new IllegalStateException("wgdirector.addressing.min-user-prefix must be between 0 and 32");
        }
        initAutoPool();
    }

    private void initAutoPool() {
        String raw = config.autoAllocatePool() == null ? "" : config.autoAllocatePool().strip();
        if (raw.isEmpty()) {
            return;
        }
        Ipv4Cidr pool = parseList("wgdirector.addressing.auto-allocate-pool", List.of(raw)).getFirst();
        int size = config.autoAllocatePrefix();
        if (size < pool.prefix() || size > 32) {
            throw new IllegalStateException("wgdirector.addressing.auto-allocate-prefix must be between the pool's prefix (/"
                    + pool.prefix() + ") and 32");
        }
        if (available.stream().noneMatch(a -> a.contains(pool))) {
            throw new IllegalStateException("wgdirector.addressing.auto-allocate-pool " + pool
                    + " must lie inside wgdirector.addressing.available");
        }
        autoPool = pool;
    }

    @Override
    public boolean autoAllocates() {
        return autoPool != null;
    }

    @Override
    public AddressPlan allocate() {
        if (autoPool == null) {
            throw new AddressRejectedException("Automatic address assignment is not configured");
        }
        List<Ipv4Cidr> taken = new ArrayList<>();
        for (Tunnel t : tunnels.findAll()) {
            try {
                taken.add(Ipv4Cidr.parse(t.getRemoteCidr()));
            } catch (IllegalArgumentException e) {
                // corrupt legacy row; validateAndPlan ignores it as well
            }
        }
        int prefix = config.autoAllocatePrefix();
        long step = 1L << (32 - prefix);
        for (long a = autoPool.first(); a + step - 1 <= autoPool.last(); a += step) {
            Ipv4Cidr candidate = Ipv4Cidr.of(a, prefix);
            if (taken.stream().anyMatch(candidate::overlaps)) {
                continue;
            }
            try {
                // admin=true: the size is chosen by the app, so the user minimum prefix does not apply
                return validateAndPlan(candidate.toString(), null, true);
            } catch (RouterUnverifiableException e) {
                throw e;   // fail closed, and do not retry the router for every candidate
            } catch (AddressRejectedException e) {
                log.debug("Auto-allocation skipped {}: {}", candidate, e.getMessage());
            }
        }
        throw new AddressRejectedException("No free /" + prefix + " left in " + autoPool
                + "; ask an administrator");
    }

    /** The router could not be read: no candidate can be verified. */
    private static final class RouterUnverifiableException extends AddressRejectedException {
        RouterUnverifiableException(String message) {
            super(message);
        }
    }

    private static List<Ipv4Cidr> parseList(String property, List<String> raw) {
        List<Ipv4Cidr> out = new ArrayList<>();
        if (raw == null) {
            return out;
        }
        for (String s : raw) {
            try {
                Ipv4Cidr c = Ipv4Cidr.parse(s == null ? "" : s.strip());
                if (c.hasHostBits()) {
                    throw new IllegalArgumentException("host bits set, did you mean " + c.network() + "?");
                }
                out.add(c);
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException("Invalid entry '" + s + "' in " + property + ": " + e.getMessage(), e);
            }
        }
        return out;
    }

    @Override
    public AddressPlan validateAndPlan(String requested, Long excludeTunnelId, boolean admin) {
        Ipv4Cidr r = parse(requested);
        if (r.hasHostBits()) {
            throw new AddressRejectedException("'" + r + "' has host bits set; did you mean " + r.network() + "?");
        }
        for (Ipv4Cidr reserved : RESERVED) {
            if (reserved.overlaps(r)) {
                throw new AddressRejectedException(r + " overlaps a reserved range (" + describe(reserved) + ") and cannot be used");
            }
        }
        if (!admin && r.prefix() < config.minUserPrefix()) {
            throw new AddressRejectedException("Network " + r + " is too large; the smallest allowed prefix is /"
                    + config.minUserPrefix());
        }
        checkClasses(r);
        if (r.contains(ptp)) {
            throw new AddressRejectedException(r + " contains the router's point-to-point address " + ptp.addressString());
        }
        checkExistingTunnels(r, excludeTunnelId);
        if (config.checkRouter()) {
            checkRouter(r);
        }
        return plan(r);
    }

    private static final String ROUTER_CONFLICT = "Network %s conflicts with a network already used on the router";

    /**
     * Rejects networks that collide with what is configured on the router outside of WGDIR:
     * non-WGDIR addresses (their networks) and non-default routes not via a WGDIR interface
     * whose destination is equal to or more specific than the request. Fails closed.
     */
    private void checkRouter(Ipv4Cidr r) {
        List<Map<String, String>> addresses;
        List<Map<String, String>> routes;
        try {
            addresses = router.print(RouterPaths.IP_ADDRESS);
            routes = router.print("/ip/route");
        } catch (RouterException e) {
            log.warn("Address check against the router failed: {}", e.getMessage());
            throw new RouterUnverifiableException("Cannot verify the address against the router right now, try again later");
        }
        for (Map<String, String> a : addresses) {
            if (isManaged(a.get("comment"))) {
                continue;
            }
            for (Ipv4Cidr n : addressNetworks(a)) {
                if (n.overlaps(r)) {
                    throw new AddressRejectedException(ROUTER_CONFLICT.formatted(r));
                }
            }
        }
        for (Map<String, String> rt : routes) {
            Ipv4Cidr dst = tryParse(rt.get("dst-address"));
            if (dst == null || dst.network().prefix() == 0 || dst.prefix() < r.prefix()) {
                continue;
            }
            if (isViaWgdirInterface(rt.get("gateway")) || isViaWgdirInterface(rt.get("immediate-gw"))) {
                continue;
            }
            if (r.contains(dst.network())) {
                throw new AddressRejectedException(ROUTER_CONFLICT.formatted(r));
            }
        }
    }

    /** True for entries owned by WGDirector: comment "WGDIR XXXX" (with a hex id). */
    private static boolean isManaged(String comment) {
        if (comment == null) {
            return false;
        }
        var m = RouterPaths.COMMENT_PATTERN.matcher(comment);
        return m.matches() && m.group(1) != null;
    }

    private boolean isViaWgdirInterface(String gw) {
        return gw != null && !interfacePrefix.isEmpty() && gw.startsWith(interfacePrefix);
    }

    private static List<Ipv4Cidr> addressNetworks(Map<String, String> a) {
        List<Ipv4Cidr> out = new ArrayList<>();
        Ipv4Cidr addr = tryParse(a.get("address"));
        if (addr == null) {
            return out;
        }
        out.add(addr.network());
        Ipv4Cidr network = tryParse(a.get("network"));
        if (addr.prefix() == 32 && network != null) {
            // point-to-point: the local address (/32) and the remote end (network, /32)
            out.add(Ipv4Cidr.of(addr.addressValue(), 32));
            out.add(Ipv4Cidr.of(network.addressValue(), 32));
        }
        return out;
    }

    private static Ipv4Cidr tryParse(String s) {
        if (s == null || s.isBlank()) {
            return null;
        }
        try {
            return Ipv4Cidr.parse(s.strip());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String describe(Ipv4Cidr reserved) {
        return reserved.prefix() == 3 ? "224.0.0.0/3 multicast/reserved/broadcast" : reserved.toString();
    }

    private static Ipv4Cidr parse(String requested) {
        if (requested == null || requested.isBlank()) {
            throw new AddressRejectedException("Please enter an IPv4 address or network, e.g. 10.1.2.0/24");
        }
        try {
            return Ipv4Cidr.parse(requested.strip());
        } catch (IllegalArgumentException e) {
            throw new AddressRejectedException(e.getMessage());
        }
    }

    private void checkClasses(Ipv4Cidr r) {
        if (available.stream().noneMatch(a -> a.contains(r))) {
            throw new AddressRejectedException(r + " is not inside any permitted address range");
        }
        // Most specific containing rule decides; deny wins on equal prefix length.
        int bestPrefix = -1;
        boolean allow = false;
        Ipv4Cidr decider = null;
        for (Ipv4Cidr a : available) {
            if (a.contains(r) && a.prefix() > bestPrefix) {
                bestPrefix = a.prefix();
                allow = true;
                decider = a;
            }
        }
        for (Ipv4Cidr w : whitelist) {
            if (w.contains(r) && w.prefix() > bestPrefix) {
                bestPrefix = w.prefix();
                allow = true;
                decider = w;
            }
        }
        for (Ipv4Cidr b : blacklist) {
            if (b.contains(r) && b.prefix() >= bestPrefix) {
                bestPrefix = b.prefix();
                allow = false;
                decider = b;
            }
        }
        if (!allow) {
            throw new AddressRejectedException(r + " is blocked by blacklisted network " + decider);
        }
        for (Ipv4Cidr b : blacklist) {
            if (b.prefix() > bestPrefix && r.contains(b)) {
                throw new AddressRejectedException(r + " contains blacklisted network " + b);
            }
        }
    }

    private void checkExistingTunnels(Ipv4Cidr r, Long excludeTunnelId) {
        for (Tunnel t : tunnels.findAll()) {
            if (excludeTunnelId != null && excludeTunnelId.equals(t.getId())) {
                continue;
            }
            Ipv4Cidr other;
            try {
                other = Ipv4Cidr.parse(t.getRemoteCidr());
            } catch (IllegalArgumentException e) {
                continue; // corrupt legacy row; cannot compare
            }
            if (other.overlaps(r)) {
                throw new AddressRejectedException(r + " overlaps the network " + other.network()
                        + " of existing tunnel " + t.getHexId());
            }
        }
    }

    private AddressPlan plan(Ipv4Cidr r) {
        String canonical = r.toString();
        if (r.prefix() == 32) {
            return new AddressPlan(canonical, ptp.addressString() + "/32", r.addressString(), canonical);
        }
        if (r.prefix() == 31) {
            long first = r.first();
            return new AddressPlan(canonical, Ipv4Cidr.dotted(first) + "/31", null, Ipv4Cidr.dotted(first + 1) + "/31");
        }
        return new AddressPlan(canonical, r.firstHost() + "/" + r.prefix(), null, r.secondHost() + "/" + r.prefix());
    }
}
