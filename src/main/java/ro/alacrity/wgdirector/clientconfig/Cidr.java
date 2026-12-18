package ro.alacrity.wgdirector.clientconfig;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

/** Minimal CIDR helper (IPv4/IPv6 literals only, no DNS lookups) used to de-duplicate AllowedIPs. */
final class Cidr {

    private final String text;
    private final byte[] address;
    private final int prefix;

    private Cidr(String text, byte[] address, int prefix) {
        this.text = text;
        this.address = address;
        this.prefix = prefix;
    }

    /** Parses "a.b.c.d[/n]" or an IPv6 literal with optional prefix; returns null when invalid. */
    static Cidr parse(String value) {
        if (value == null) {
            return null;
        }
        String v = value.trim();
        String host = v;
        Integer len = null;
        int slash = v.indexOf('/');
        if (slash >= 0) {
            host = v.substring(0, slash);
            try {
                len = Integer.parseInt(v.substring(slash + 1));
            } catch (NumberFormatException e) {
                return null;
            }
        }
        if (host.isEmpty() || !host.matches("[0-9A-Fa-f:.]+")) {
            return null; // never trigger a DNS lookup
        }
        byte[] bytes;
        try {
            bytes = InetAddress.getByName(host).getAddress();
        } catch (UnknownHostException e) {
            return null;
        }
        int max = bytes.length * 8;
        int p = len == null ? max : len;
        if (p < 0 || p > max) {
            return null;
        }
        return new Cidr(v, bytes, p);
    }

    String text() {
        return text;
    }

    int prefix() {
        return prefix;
    }

    boolean sameNetwork(Cidr o) {
        return prefix == o.prefix && contains(o);
    }

    /** True when {@code o} lies inside this network (or equals it). */
    boolean contains(Cidr o) {
        if (address.length != o.address.length || o.prefix < prefix) {
            return false;
        }
        int full = prefix / 8;
        for (int i = 0; i < full; i++) {
            if (address[i] != o.address[i]) {
                return false;
            }
        }
        int rem = prefix % 8;
        if (rem == 0) {
            return true;
        }
        int mask = (0xFF << (8 - rem)) & 0xFF;
        return (address[full] & mask) == (o.address[full] & mask);
    }

    /** Drops invalid entries, duplicates and entries contained in another entry; keeps first-seen order. */
    static List<String> dedupe(List<String> entries) {
        List<Cidr> parsed = new ArrayList<>();
        for (String e : entries) {
            Cidr c = parse(e);
            if (c != null) {
                parsed.add(c);
            }
        }
        List<String> out = new ArrayList<>();
        for (int i = 0; i < parsed.size(); i++) {
            Cidr c = parsed.get(i);
            boolean redundant = false;
            for (int j = 0; j < parsed.size() && !redundant; j++) {
                if (i == j) {
                    continue;
                }
                Cidr other = parsed.get(j);
                if (other.contains(c) && (!other.sameNetwork(c) || j < i)) {
                    redundant = true;
                }
            }
            if (!redundant) {
                out.add(c.text());
            }
        }
        return out;
    }
}
