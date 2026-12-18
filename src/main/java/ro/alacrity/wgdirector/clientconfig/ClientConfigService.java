package ro.alacrity.wgdirector.clientconfig;

import ro.alacrity.wgdirector.domain.Tunnel;

/**
 * Renders the client side of a tunnel so the user can import it on their machine.
 * When the tunnel has no client private key (user supplied their own public key) the
 * PrivateKey line is a placeholder "<your private key>".
 */
public interface ClientConfigService {
    /** wg-quick / official WireGuard app .conf file content. */
    String wgQuick(Tunnel tunnel);

    /** systemd-networkd .netdev file content. */
    String networkdNetdev(Tunnel tunnel);

    /** systemd-networkd .network file content. */
    String networkdNetwork(Tunnel tunnel);

    /** PNG bytes of a QR code containing the wg-quick config (official WireGuard mobile apps). */
    byte[] qrPng(Tunnel tunnel);
}
