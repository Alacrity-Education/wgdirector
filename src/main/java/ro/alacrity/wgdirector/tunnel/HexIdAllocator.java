package ro.alacrity.wgdirector.tunnel;

import java.security.SecureRandom;

import org.springframework.stereotype.Component;

import ro.alacrity.wgdirector.domain.TunnelRepository;

/** Picks a random, unused upper-case hex id; grows from 4 to 6 digits when the space gets crowded. */
@Component
public class HexIdAllocator {
    static final int ATTEMPTS_PER_LENGTH = 20;
    private static final int MIN_DIGITS = 4;
    private static final int MAX_DIGITS = 6;

    private final TunnelRepository tunnels;
    private final SecureRandom random = new SecureRandom();

    public HexIdAllocator(TunnelRepository tunnels) {
        this.tunnels = tunnels;
    }

    public String allocate() {
        for (int digits = MIN_DIGITS; digits <= MAX_DIGITS; digits++) {
            for (int i = 0; i < ATTEMPTS_PER_LENGTH; i++) {
                String candidate = randomHex(digits);
                if (!tunnels.existsByHexId(candidate)) {
                    return candidate;
                }
            }
        }
        throw new TunnelOperationException("Could not allocate a tunnel id, please try again");
    }

    private String randomHex(int digits) {
        int value = random.nextInt(1 << (4 * digits));
        return String.format("%0" + digits + "X", value);
    }
}
