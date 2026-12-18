package ro.alacrity.wgdirector.membership;

import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.jwt.JwtDecoder;

/** Creates (verifying) ID-token decoders; pluggable so tests can stub signature verification. */
public interface JwtDecoderFactory {
    JwtDecoder create(ClientRegistration registration);
}
