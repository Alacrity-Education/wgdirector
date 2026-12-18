package ro.alacrity.wgdirector.diagnostics;

import java.time.Instant;

/**
 * @param peerPresent      peer entry exists on the router
 * @param lastHandshake    raw RouterOS value (e.g. "1m23s") or null if never
 * @param rxBytes          bytes received from peer, null if unknown
 * @param txBytes          bytes sent to peer, null if unknown
 * @param currentEndpoint  "ip:port" the peer was last seen from, or null
 * @param pingTarget       address pinged
 * @param pingSent         packets sent
 * @param pingReceived     packets received
 * @param pingAvgRtt       raw RouterOS avg-rtt, or null
 * @param error            non-null when diagnostics could not be completed (message safe to display)
 */
public record DiagnosticsResult(Instant at, boolean peerPresent, String lastHandshake, Long rxBytes, Long txBytes,
                                String currentEndpoint, String pingTarget, int pingSent, int pingReceived,
                                String pingAvgRtt, String error) {
}
