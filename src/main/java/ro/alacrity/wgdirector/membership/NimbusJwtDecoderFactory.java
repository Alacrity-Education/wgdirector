package ro.alacrity.wgdirector.membership;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;

/**
 * Verifies ID tokens: signature against the provider's JWK set (RS256/ES256 only), timestamps,
 * issuer (when the registration has an issuer-uri) and audience (must contain our client id).
 */
@Component
public class NimbusJwtDecoderFactory implements JwtDecoderFactory {

    private static final Logger log = LoggerFactory.getLogger(NimbusJwtDecoderFactory.class);

    private final ConcurrentMap<String, JwtDecoder> cache = new ConcurrentHashMap<>();

    @Override
    public JwtDecoder create(ClientRegistration registration) {
        return cache.computeIfAbsent(registration.getRegistrationId(), id -> {
            String uri = registration.getProviderDetails().getJwkSetUri();
            if (uri == null || uri.isBlank()) {
                throw new IllegalStateException("no jwk-set-uri configured for registration " + id);
            }
            NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(uri)
                    .jwsAlgorithm(SignatureAlgorithm.RS256)
                    .jwsAlgorithm(SignatureAlgorithm.ES256)
                    .build();
            decoder.setJwtValidator(validator(registration));
            return decoder;
        });
    }

    static OAuth2TokenValidator<Jwt> validator(ClientRegistration registration) {
        String issuer = registration.getProviderDetails().getIssuerUri();
        OAuth2TokenValidator<Jwt> base;
        if (issuer == null || issuer.isBlank()) {
            log.warn("No issuer-uri configured for registration {}; id_token issuer is NOT validated",
                    registration.getRegistrationId());
            base = JwtValidators.createDefault();
        } else {
            base = JwtValidators.createDefaultWithIssuer(issuer);
        }
        String clientId = registration.getClientId();
        OAuth2TokenValidator<Jwt> audience = jwt -> jwt.getAudience() != null && jwt.getAudience().contains(clientId)
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "audience does not contain client id", null));
        return new DelegatingOAuth2TokenValidator<>(base, audience);
    }
}
