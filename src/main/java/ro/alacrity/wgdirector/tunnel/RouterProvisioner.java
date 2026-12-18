package ro.alacrity.wgdirector.tunnel;

import ro.alacrity.wgdirector.domain.Tunnel;

/**
 * Router-side creation and deletion flows for one tunnel, idempotent:
 * provision() creates interface, then peer, then ip address (each found by comment "WGDIR xxxx"
 * is reused/updated instead of duplicated); on failure it rolls back what it created.
 * deprovision() removes ip address, peer, interface (in that order) matching the comment;
 * missing entries are fine.
 */
public interface RouterProvisioner {
    void provision(Tunnel tunnel);

    void deprovision(Tunnel tunnel);
}
