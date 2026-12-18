package ro.alacrity.wgdirector.tunnel;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;

import org.junit.jupiter.api.Test;

class WireGuardKeysTest {

    @Test
    void derivesKnownPublicKey() {
        assertThat(WireGuardKeys.publicFromPrivate("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="))
                .isEqualTo("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=");
    }

    @Test
    void rfc7748Vector() {
        // RFC 7748 section 6.1: Alice's private key and public key (hex, already little-endian byte order).
        byte[] priv = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        byte[] pub = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assertThat(WireGuardKeys.publicFromPrivate(Base64.getEncoder().encodeToString(priv)))
                .isEqualTo(Base64.getEncoder().encodeToString(pub));
    }

    @Test
    void generatedKeysAreValidAndConsistent() {
        var pair = WireGuardKeys.generateKeyPair();
        assertThat(pair.privateKey()).hasSize(44);
        assertThat(pair.publicKey()).hasSize(44);
        assertThat(WireGuardKeys.isValidKey(pair.privateKey())).isTrue();
        assertThat(WireGuardKeys.publicFromPrivate(pair.privateKey())).isEqualTo(pair.publicKey());
        byte[] raw = Base64.getDecoder().decode(pair.privateKey());
        assertThat(raw[0] & 7).isZero();
        assertThat(raw[31] & 0xC0).isEqualTo(0x40);
        assertThat(pair.toString()).doesNotContain(pair.privateKey());
    }

    @Test
    void presharedKeyAndValidation() {
        assertThat(WireGuardKeys.isValidKey(WireGuardKeys.generatePresharedKey())).isTrue();
        assertThat(WireGuardKeys.isValidKey(null)).isFalse();
        assertThat(WireGuardKeys.isValidKey("")).isFalse();
        assertThat(WireGuardKeys.isValidKey("not base64 at all!!")).isFalse();
        assertThat(WireGuardKeys.isValidKey(Base64.getEncoder().encodeToString(new byte[31]))).isFalse();
        assertThat(WireGuardKeys.isValidKey(Base64.getEncoder().encodeToString(new byte[33]))).isFalse();
        assertThatThrownBy(() -> WireGuardKeys.publicFromPrivate("abc")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void requiresCanonicalBase64AndRejectsZeroKey() {
        String zero = Base64.getEncoder().encodeToString(new byte[32]);
        assertThat(WireGuardKeys.isValidKey(zero)).isFalse();
        String key = WireGuardKeys.generateKeyPair().publicKey();
        assertThat(WireGuardKeys.isValidKey("  " + key + "\n")).isTrue();
        // 32 bytes encode to 43 chars + '='; the last char carries 2 padding bits that must be zero.
        byte[] raw = Base64.getDecoder().decode(key);
        String nonCanonical = key.substring(0, 42) + "B=".replace("B", key.charAt(42) == 'B' ? "C" : "B");
        assertThat(Base64.getEncoder().encodeToString(Base64.getDecoder().decode(nonCanonical))).isNotEqualTo(nonCanonical);
        assertThat(WireGuardKeys.isValidKey(nonCanonical)).isFalse();
        assertThat(raw).hasSize(32);
    }

    private static byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) {
            b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return b;
    }
}
