package ro.alacrity.wgdirector.address;

import java.util.Objects;

/**
 * Immutable IPv4 address with prefix length. Parsed manually and strictly (never via
 * {@code InetAddress}, which could trigger DNS lookups). The address is kept as given, so host
 * bits may be set; use {@link #hasHostBits()} / {@link #network()} to inspect and normalise.
 */
public final class Ipv4Cidr {

    private static final long MASK32 = 0xFFFFFFFFL;

    private final long address;
    private final int prefix;

    private Ipv4Cidr(long address, int prefix) {
        this.address = address;
        this.prefix = prefix;
    }

    /** Build from a 32-bit address (low 32 bits of {@code address}) and prefix 0..32. */
    public static Ipv4Cidr of(long address, int prefix) {
        if (prefix < 0 || prefix > 32) {
            throw new IllegalArgumentException("Prefix length must be between 0 and 32");
        }
        return new Ipv4Cidr(address & MASK32, prefix);
    }

    /**
     * Parse "a.b.c.d" (treated as /32) or "a.b.c.d/n".
     *
     * @throws IllegalArgumentException with a user-presentable message on any malformed input
     */
    public static Ipv4Cidr parse(String text) {
        if (text == null || text.isEmpty()) {
            throw new IllegalArgumentException("No network given");
        }
        if (text.indexOf(':') >= 0) {
            throw new IllegalArgumentException("Only IPv4 addresses are supported");
        }
        int slash = text.indexOf('/');
        String addr = slash < 0 ? text : text.substring(0, slash);
        int prefix = 32;
        if (slash >= 0) {
            String p = text.substring(slash + 1);
            if (!isDecimal(p, 2)) {
                throw new IllegalArgumentException("Invalid prefix length in '" + text + "'; expected a number from 0 to 32");
            }
            prefix = Integer.parseInt(p);
            if (prefix > 32) {
                throw new IllegalArgumentException("Prefix length must be between 0 and 32, got " + prefix);
            }
        }
        String[] octets = addr.split("\\.", -1);
        if (octets.length != 4) {
            throw new IllegalArgumentException("'" + text + "' is not a valid IPv4 address or network (expected a.b.c.d or a.b.c.d/n)");
        }
        long value = 0;
        for (String o : octets) {
            if (!isDecimal(o, 3)) {
                throw new IllegalArgumentException("'" + text + "' is not a valid IPv4 address or network (expected a.b.c.d or a.b.c.d/n)");
            }
            int n = Integer.parseInt(o);
            if (n > 255) {
                throw new IllegalArgumentException("Octet out of range (0-255) in '" + text + "'");
            }
            value = (value << 8) | n;
        }
        return new Ipv4Cidr(value, prefix);
    }

    /** ASCII digits only, 1..maxLen chars, no leading zero unless the value is exactly "0". */
    private static boolean isDecimal(String s, int maxLen) {
        if (s.isEmpty() || s.length() > maxLen) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return s.length() == 1 || s.charAt(0) != '0';
    }

    private long mask() {
        return prefix == 0 ? 0 : (MASK32 << (32 - prefix)) & MASK32;
    }

    /** The same prefix with all host bits cleared. */
    public Ipv4Cidr network() {
        return new Ipv4Cidr(address & mask(), prefix);
    }

    public int prefix() {
        return prefix;
    }

    /** The address as a 32-bit unsigned value. */
    public long addressValue() {
        return address;
    }

    public boolean hasHostBits() {
        return (address & ~mask() & MASK32) != 0;
    }

    /** First address of the network as an unsigned value. */
    public long first() {
        return address & mask();
    }

    /** Last address of the network as an unsigned value. */
    public long last() {
        return first() | (~mask() & MASK32);
    }

    /** True when {@code other} lies entirely inside this network (equal counts). */
    public boolean contains(Ipv4Cidr other) {
        return other.prefix >= prefix && (other.address & mask()) == first();
    }

    public boolean containsAddress(long ip) {
        return (ip & mask()) == first();
    }

    /** True when the two networks share at least one address (one contains the other). */
    public boolean overlaps(Ipv4Cidr other) {
        return contains(other) || other.contains(this);
    }

    /** First usable host of the network (network address + 1), dotted. */
    public String firstHost() {
        return dotted(first() + 1);
    }

    /** Second usable host of the network (network address + 2), dotted. */
    public String secondHost() {
        return dotted(first() + 2);
    }

    /** Network address, dotted, without prefix. */
    public String addressString() {
        return dotted(address);
    }

    static String dotted(long v) {
        return ((v >> 24) & 0xFF) + "." + ((v >> 16) & 0xFF) + "." + ((v >> 8) & 0xFF) + "." + (v & 0xFF);
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof Ipv4Cidr c && c.address == address && c.prefix == prefix;
    }

    @Override
    public int hashCode() {
        return Objects.hash(address, prefix);
    }

    /** Canonical "a.b.c.d/n" (address as held, host bits not cleared). */
    @Override
    public String toString() {
        return dotted(address) + "/" + prefix;
    }
}
