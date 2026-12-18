package ro.alacrity.wgdirector.tunnel;

public class TunnelNotFoundException extends RuntimeException {
    public TunnelNotFoundException(long id) {
        super("Tunnel " + id + " not found");
    }
}
