package ro.alacrity.wgdirector.web;

import ro.alacrity.wgdirector.tunnel.CreateTunnelRequest;

/**
 * Mutable form-backing bean for the "new tunnel" page. Unchecked checkboxes are simply absent
 * from the POST, so booleans default to false on binding. Validation is delegated to the
 * constraints on {@link CreateTunnelRequest}.
 */
public class TunnelForm {

    private String name = "";
    private String remote = "";
    private String clientPublicKey = "";
    private boolean usePresharedKey;
    private boolean enabled;

    public static TunnelForm defaults() {
        TunnelForm f = new TunnelForm();
        f.usePresharedKey = true;
        f.enabled = true;
        return f;
    }

    public CreateTunnelRequest toRequest() {
        String key = clientPublicKey == null || clientPublicKey.isBlank() ? null : clientPublicKey.trim();
        return new CreateTunnelRequest(name == null ? null : name.trim(), remote == null ? null : remote.trim(), key,
                usePresharedKey, enabled);
    }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getRemote() { return remote; }
    public void setRemote(String remote) { this.remote = remote; }
    public String getClientPublicKey() { return clientPublicKey; }
    public void setClientPublicKey(String clientPublicKey) { this.clientPublicKey = clientPublicKey; }
    public boolean isUsePresharedKey() { return usePresharedKey; }
    public void setUsePresharedKey(boolean usePresharedKey) { this.usePresharedKey = usePresharedKey; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
}
