package ro.alacrity.wgdirector.membership;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Set;

/** Normalises a "groups" claim value (JSON array or comma separated; spaces are NOT separators string) into a set. */
final class GroupClaims {

    private GroupClaims() {
    }

    static Set<String> parse(Object value) {
        Set<String> out = new LinkedHashSet<>();
        if (value instanceof Collection<?> c) {
            for (Object o : c) {
                if (o != null && !o.toString().isBlank()) {
                    out.add(o.toString().trim());
                }
            }
        } else if (value instanceof String s) {
            for (String part : s.split(",")) {
                if (!part.isBlank()) {
                    out.add(part.trim());
                }
            }
        }
        return out;
    }
}
