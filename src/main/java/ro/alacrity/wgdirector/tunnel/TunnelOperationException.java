package ro.alacrity.wgdirector.tunnel;

/** A user-facing failure (e.g. router unreachable, quota exceeded, no free port). Message is safe to display. */
public class TunnelOperationException extends RuntimeException {
    public TunnelOperationException(String message) {
        super(message);
    }

    public TunnelOperationException(String message, Throwable cause) {
        super(message, cause);
    }
}
