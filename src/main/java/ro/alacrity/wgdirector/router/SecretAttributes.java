package ro.alacrity.wgdirector.router;

import java.util.Map;
import java.util.Set;

import ro.alacrity.wgdirector.tunnel.WireGuardKeys;

/**
 * Comparison of secret attributes (WireGuard private and preshared keys) against what the router returns.
 *
 * <p>A RouterOS user without the {@code sensitive} policy reads secrets as a run of asterisks
 * ({@code private-key=*****}). WGDirector's API user deliberately lacks that policy, because it would also expose
 * every other secret on the router. So:
 * <ul>
 *   <li>{@code private-key} masked: verified through the {@code public-key} the router derives from it, which is
 *       readable without {@code sensitive};</li>
 *   <li>{@code preshared-key} masked: cannot be verified and is treated as matching;</li>
 *   <li>not returned at all: nothing to compare, treated as matching;</li>
 *   <li>returned in clear (user has {@code sensitive}): compared literally.</li>
 * </ul>
 */
public final class SecretAttributes {
    public static final String PRIVATE_KEY = "private-key";
    public static final String PRESHARED_KEY = "preshared-key";
    public static final Set<String> KEYS = Set.of(PRIVATE_KEY, PRESHARED_KEY);

    private SecretAttributes() {
    }

    public static boolean isSecret(String key) {
        return KEYS.contains(key);
    }

    /** True for the value RouterOS prints instead of a secret the user may not read. */
    public static boolean isMasked(String value) {
        return value != null && !value.isEmpty() && value.chars().allMatch(c -> c == '*');
    }

    /**
     * Whether the secret {@code key} of a router entry matches {@code expected}, as far as the router lets us see.
     *
     * @param entry the router entry as printed (used for {@code public-key} when the private key is masked)
     */
    public static boolean matches(String key, String expected, Map<String, String> entry) {
        String actual = entry.get(key);
        if (actual == null) {
            return true;
        }
        if (!isMasked(actual)) {
            return actual.trim().equals(expected == null ? "" : expected.trim());
        }
        if (PRIVATE_KEY.equals(key)) {
            String publicKey = entry.get("public-key");
            if (publicKey == null || expected == null) {
                return true;
            }
            try {
                return publicKey.trim().equals(WireGuardKeys.publicFromPrivate(expected.trim()));
            } catch (IllegalArgumentException e) {
                return true;   // stored key is not a valid WireGuard key: nothing we can derive or compare
            }
        }
        return true;   // masked preshared key: unverifiable without the sensitive policy
    }
}
