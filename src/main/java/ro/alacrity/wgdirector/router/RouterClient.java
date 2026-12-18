package ro.alacrity.wgdirector.router;

import java.util.List;
import java.util.Map;

/**
 * Thin, generic access to the MikroTik RouterOS API (binary API, port 8728 / 8729).
 * Paths use the API menu syntax, e.g. "/interface/wireguard", "/interface/wireguard/peers", "/ip/address".
 * Attribute maps use the RouterOS property names without '=' prefix (e.g. "listen-port", "comment", ".id").
 * Implementations must be thread safe. All failures are reported as {@link RouterException}.
 */
public interface RouterClient {

    /** "print" on a menu; returns each item (including ".id") as an ordered attribute map. */
    List<Map<String, String>> print(String path);

    /** "print" with exact-match queries, e.g. Map.of("comment", "WGDIR 0A1B") -> "?comment=WGDIR 0A1B". */
    List<Map<String, String>> print(String path, Map<String, String> query);

    /** "add"; returns the new item's ".id" (from !done =ret=). */
    String add(String path, Map<String, String> attributes);

    /** "set" on the item with the given ".id". */
    void set(String path, String id, Map<String, String> attributes);

    /** "remove" the item with the given ".id". */
    void remove(String path, String id);

    /**
     * Run an arbitrary command (e.g. "/ping" with address/count) and return every !re reply
     * as an attribute map. Implementations must honour {@code timeout}: give up (and cancel the
     * command on the router with /cancel or by closing the connection) when it elapses.
     */
    List<Map<String, String>> execute(String command, Map<String, String> arguments, java.time.Duration timeout);
}
