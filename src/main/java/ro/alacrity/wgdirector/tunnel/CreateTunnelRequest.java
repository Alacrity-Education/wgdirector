package ro.alacrity.wgdirector.tunnel;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * @param name            user label
 * @param remote          network ("10.1.2.0/24") or single IP ("10.1.2.3"); blank = automatic assignment (if configured)
 * @param clientPublicKey optional: user-supplied WireGuard public key (then no client private key is generated/stored)
 * @param usePresharedKey generate a preshared key
 * @param enabled         create directly enabled (provisioned on the router)
 */
public record CreateTunnelRequest(
        @NotBlank @Size(max = 64) @Pattern(regexp = "[\\p{L}\\p{N} ._-]+", message = "letters, digits, space . _ - only") String name,
        @Size(max = 43) String remote,
        @Size(max = 64) String clientPublicKey,
        boolean usePresharedKey,
        boolean enabled) {
}
