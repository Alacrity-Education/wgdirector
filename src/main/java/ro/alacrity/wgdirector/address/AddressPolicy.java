package ro.alacrity.wgdirector.address;

/** Validates a requested remote network/IP and computes router/client addressing for it. */
public interface AddressPolicy {

    /**
     * Validate a user-entered network ("10.1.2.0/24") or single IP ("10.1.2.3", treated as /32).
     * Rejects: unparsable/non-IPv4 input, input with host bits set (e.g. 10.1.2.3/24),
     * outside every available class, denied by the most specific matching whitelist/blacklist
     * rule, overlapping a more specific blacklisted network, overlapping any existing tunnel's
     * remote network (excluding {@code excludeTunnelId}), prefix shorter than the configured
     * minimum for non-admins.
     *
     * @return the plan on success
     * @throws AddressRejectedException with a human readable reason otherwise
     */
    AddressPlan validateAndPlan(String requested, Long excludeTunnelId, boolean admin);

    /** True when {@code wgdirector.addressing.auto-allocate-pool} is configured. */
    default boolean autoAllocates() {
        return false;
    }

    /**
     * Pick the lowest free block of the configured size in the auto-allocation pool that passes every check of
     * {@link #validateAndPlan} (classes, existing tunnels, router conflicts).
     *
     * @throws AddressRejectedException when not configured, the pool is exhausted, or the router cannot be read
     */
    default AddressPlan allocate() {
        throw new AddressRejectedException("Automatic address assignment is not configured");
    }
}
