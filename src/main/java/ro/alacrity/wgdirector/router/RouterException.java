package ro.alacrity.wgdirector.router;

/** Any failure talking to the router: connection, authentication, !trap or !fatal replies. */
public class RouterException extends RuntimeException {
    public RouterException(String message) {
        super(message);
    }

    public RouterException(String message, Throwable cause) {
        super(message, cause);
    }
}
