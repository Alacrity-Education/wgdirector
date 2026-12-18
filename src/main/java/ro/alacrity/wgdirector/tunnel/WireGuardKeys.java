package ro.alacrity.wgdirector.tunnel;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.security.spec.XECPublicKeySpec;
import java.util.Base64;

import javax.crypto.KeyAgreement;

/**
 * WireGuard key helpers (equivalent of {@code wg genkey}, {@code wg pubkey}, {@code wg genpsk})
 * implemented with the JDK's X25519 support. Keys are the raw 32 bytes, standard base64 (44 chars).
 */
public final class WireGuardKeys {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int KEY_LENGTH = 32;

    private WireGuardKeys() {
    }

    /** A private/public pair, both base64. toString never prints the private key. */
    public record KeyPair(String privateKey, String publicKey) {
        @Override
        public String toString() {
            return "KeyPair[publicKey=" + publicKey + "]";
        }
    }

    public static KeyPair generateKeyPair() {
        byte[] scalar = new byte[KEY_LENGTH];
        RANDOM.nextBytes(scalar);
        clamp(scalar);
        String priv = Base64.getEncoder().encodeToString(scalar);
        return new KeyPair(priv, publicFromPrivate(priv));
    }

    public static String generatePresharedKey() {
        byte[] psk = new byte[KEY_LENGTH];
        RANDOM.nextBytes(psk);
        return Base64.getEncoder().encodeToString(psk);
    }

    /** Public key = X25519(private, basepoint 9). */
    public static String publicFromPrivate(String privateKeyBase64) {
        byte[] scalar = decode(privateKeyBase64);
        if (scalar == null) {
            throw new IllegalArgumentException("Invalid WireGuard private key");
        }
        try {
            KeyFactory kf = KeyFactory.getInstance("XDH");
            var priv = kf.generatePrivate(new XECPrivateKeySpec(NamedParameterSpec.X25519, scalar));
            var basePoint = kf.generatePublic(new XECPublicKeySpec(NamedParameterSpec.X25519, BigInteger.valueOf(9)));
            KeyAgreement ka = KeyAgreement.getInstance("XDH");
            ka.init(priv);
            ka.doPhase(basePoint, true);
            // The shared secret with the base point is the little-endian u-coordinate = the public key.
            return Base64.getEncoder().encodeToString(ka.generateSecret());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("X25519 not available", e);
        }
    }

    /**
     * True when the (trimmed) string is canonical base64 of exactly 32 bytes (decode then re-encode
     * must reproduce the input) and not the all-zero key.
     */
    public static boolean isValidKey(String key) {
        return decode(key) != null;
    }

    private static byte[] decode(String key) {
        if (key == null) {
            return null;
        }
        String k = key.trim();
        if (k.length() != 44) {
            return null;
        }
        try {
            byte[] raw = Base64.getDecoder().decode(k);
            if (raw.length != KEY_LENGTH || !Base64.getEncoder().encodeToString(raw).equals(k)) {
                return null;
            }
            for (byte b : raw) {
                if (b != 0) {
                    return raw;
                }
            }
            return null; // all-zero key
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static void clamp(byte[] k) {
        k[0] &= (byte) 248;
        k[31] &= 127;
        k[31] |= 64;
    }
}
