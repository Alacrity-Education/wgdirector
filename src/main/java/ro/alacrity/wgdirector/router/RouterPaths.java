package ro.alacrity.wgdirector.router;

public final class RouterPaths {
    public static final String WIREGUARD = "/interface/wireguard";
    public static final String WIREGUARD_PEERS = "/interface/wireguard/peers";
    public static final String IP_ADDRESS = "/ip/address";
    /** Every managed entry has a comment "WGDIR" optionally followed by " " + 4-6 upper-case hex digits. */
    public static final String COMMENT_PREFIX = "WGDIR";
    public static final java.util.regex.Pattern COMMENT_PATTERN =
            java.util.regex.Pattern.compile("^WGDIR(?: ([0-9A-F]{4,6}))?$");

    private RouterPaths() {
    }
}
