package ro.alacrity.wgdirector.router;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;

import org.junit.jupiter.api.Test;

import ro.alacrity.wgdirector.tunnel.WireGuardKeys;

class SecretAttributesTest {
    private final WireGuardKeys.KeyPair kp = WireGuardKeys.generateKeyPair();
    private final WireGuardKeys.KeyPair other = WireGuardKeys.generateKeyPair();

    @Test
    void maskDetection() {
        assertThat(SecretAttributes.isMasked("*****")).isTrue();
        assertThat(SecretAttributes.isMasked("*")).isTrue();
        assertThat(SecretAttributes.isMasked("")).isFalse();
        assertThat(SecretAttributes.isMasked(null)).isFalse();
        assertThat(SecretAttributes.isMasked(kp.privateKey())).isFalse();
    }

    @Test
    void clearValuesAreComparedLiterally() {
        assertThat(SecretAttributes.matches("private-key", kp.privateKey(),
                Map.of("private-key", kp.privateKey()))).isTrue();
        assertThat(SecretAttributes.matches("private-key", kp.privateKey(),
                Map.of("private-key", other.privateKey()))).isFalse();
        assertThat(SecretAttributes.matches("preshared-key", "PSK=", Map.of("preshared-key", ""))).isFalse();
    }

    @Test
    void maskedPrivateKeyIsVerifiedThroughPublicKey() {
        assertThat(SecretAttributes.matches("private-key", kp.privateKey(),
                Map.of("private-key", "*****", "public-key", kp.publicKey()))).isTrue();
        assertThat(SecretAttributes.matches("private-key", kp.privateKey(),
                Map.of("private-key", "*****", "public-key", other.publicKey()))).isFalse();
    }

    @Test
    void unverifiableSecretsCountAsMatching() {
        assertThat(SecretAttributes.matches("private-key", kp.privateKey(), Map.of())).isTrue();
        assertThat(SecretAttributes.matches("private-key", kp.privateKey(), Map.of("private-key", "*****"))).isTrue();
        assertThat(SecretAttributes.matches("private-key", "not-a-key", Map.of("private-key", "*****",
                "public-key", kp.publicKey()))).isTrue();
        assertThat(SecretAttributes.matches("preshared-key", "PSK=", Map.of("preshared-key", "*****"))).isTrue();
    }
}
