package ro.alacrity.wgdirector.diagnostics;

import ro.alacrity.wgdirector.domain.Tunnel;

public interface DiagnosticsService {
    /** Reads last handshake / transfer counters from the router peer and pings the client address from the router (5 s timeout). */
    DiagnosticsResult run(Tunnel tunnel);
}
