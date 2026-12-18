package ro.alacrity.wgdirector.tunnel;

/**
 * A router-side failure. {@link #getMessage()} is generic and safe to show to users; the raw
 * router/IO text is only available via {@link #getDetail()} and must go to logs and
 * {@code Tunnel.lastError} (admin-only display), never into user-facing messages.
 */
public class RouterOperationException extends TunnelOperationException {
    private final String reference;
    private final String detail;

    public RouterOperationException(String reference, String detail, Throwable cause) {
        super("The router rejected the change (reference " + reference
                + "); an administrator has been notified via the logs.", cause);
        this.reference = reference;
        this.detail = detail;
    }

    /** Support reference, e.g. "WGDIR 0A1B". */
    public String getReference() {
        return reference;
    }

    /** Raw failure text; may contain router internals. Not for end users. */
    public String getDetail() {
        return detail;
    }
}
