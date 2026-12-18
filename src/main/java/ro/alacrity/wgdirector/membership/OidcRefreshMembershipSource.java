package ro.alacrity.wgdirector.membership;

import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.AppUser;
import ro.alacrity.wgdirector.domain.AppUserRepository;

/**
 * Re-checks membership with the refresh token stored at login: redeems it at the provider's token
 * endpoint and reads the groups claim from the fresh ID token (signature verified) or, if there is
 * none, from the userinfo endpoint. A rotated refresh token is saved back on the user.
 */
@Component
@ConditionalOnProperty(name = "wgdirector.membership.source", havingValue = "oidc-refresh", matchIfMissing = true)
public class OidcRefreshMembershipSource implements MembershipSource {

    private static final Logger log = LoggerFactory.getLogger(OidcRefreshMembershipSource.class);
    private static final ParameterizedTypeReference<Map<String, Object>> MAP_TYPE = new ParameterizedTypeReference<>() { };

    private final WgDirectorProperties props;
    private final ClientRegistrationRepository registrations;
    private final AppUserRepository users;
    private final JwtDecoderFactory decoders;
    private final RestClient restClient;
    private final Set<String> warnedNoToken = ConcurrentHashMap.newKeySet();

    public OidcRefreshMembershipSource(WgDirectorProperties props, ClientRegistrationRepository registrations,
            AppUserRepository users, JwtDecoderFactory decoders, RestClient.Builder builder) {
        this.props = props;
        this.registrations = registrations;
        this.users = users;
        this.decoders = decoders;
        this.restClient = builder.build();
    }

    @Override
    public Optional<Set<String>> currentGroups(AppUser user) {
        String refreshToken = user.getRefreshToken();
        if (refreshToken == null || refreshToken.isBlank()) {
            if (warnedNoToken.add(user.getSubject())) {
                log.warn("User {} has no refresh token stored (is offline_access scope granted?); cannot re-check membership",
                        user.getUsername());
            }
            if (props.membership().revokeWithoutRefreshToken()) {
                // Cannot prove the user is still entitled: fail closed.
                return Optional.empty();
            }
            throw new MembershipLookupException("no refresh token for user " + user.getUsername(), null);
        }
        warnedNoToken.remove(user.getSubject());

        ClientRegistration reg = registrations.findByRegistrationId(props.security().registrationId());
        if (reg == null) {
            throw new MembershipLookupException("unknown client registration " + props.security().registrationId(), null);
        }
        Map<String, Object> tokens;
        try {
            tokens = redeem(reg, refreshToken);
        } catch (RestClientResponseException e) {
            HttpStatusCode status = e.getStatusCode();
            if (status.value() == 400 && e.getResponseBodyAsString().contains("invalid_grant")) {
                log.info("Refresh token of user {} was rejected (invalid_grant)", user.getUsername());
                return Optional.empty();
            }
            throw new MembershipLookupException("token endpoint returned HTTP " + status.value(), e);
        } catch (RestClientException e) {
            throw new MembershipLookupException("token endpoint unreachable", e);
        }
        if (tokens == null) {
            throw new MembershipLookupException("empty token response", null);
        }

        // Store the rotated refresh token before anything else can fail.
        if (tokens.get("refresh_token") instanceof String rotated && !rotated.isBlank() && !rotated.equals(refreshToken)) {
            user.setRefreshToken(rotated);
            users.save(user);
        }

        Object claim = null;
        boolean found = false;
        if (tokens.get("id_token") instanceof String idToken && !idToken.isBlank()) {
            try {
                Jwt jwt = decoders.create(reg).decode(idToken);
                if (!user.getSubject().equals(jwt.getSubject())) {
                    throw new MembershipLookupException("id_token subject mismatch for user " + user.getUsername(), null);
                }
                if (jwt.getClaims().containsKey(props.security().groupsClaim())) {
                    claim = jwt.getClaims().get(props.security().groupsClaim());
                    found = true;
                }
            } catch (JwtException e) {
                throw new MembershipLookupException("id_token validation failed", e);
            }
        }
        if (!found) {
            claim = fromUserInfo(reg, tokens, user);
        }
        return Optional.of(GroupClaims.parse(claim));
    }

    private Object fromUserInfo(ClientRegistration reg, Map<String, Object> tokens, AppUser user) {
        String uri = reg.getProviderDetails().getUserInfoEndpoint().getUri();
        if (uri == null || !(tokens.get("access_token") instanceof String access)) {
            throw new MembershipLookupException("no id_token groups and no userinfo access possible", null);
        }
        try {
            Map<String, Object> info = restClient.get().uri(uri)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + access)
                    .accept(MediaType.APPLICATION_JSON)
                    .retrieve().body(MAP_TYPE);
            if (info == null) {
                throw new MembershipLookupException("empty userinfo response", null);
            }
            Object sub = info.get("sub");
            if (!(sub instanceof String subject) || !user.getSubject().equals(subject)) {
                throw new MembershipLookupException("userinfo subject missing or mismatched", null);
            }
            return info.get(props.security().groupsClaim());
        } catch (RestClientException e) {
            throw new MembershipLookupException("userinfo lookup failed", e);
        }
    }

    private Map<String, Object> redeem(ClientRegistration reg, String refreshToken) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "refresh_token");
        form.add("refresh_token", refreshToken);
        RestClient.RequestBodySpec req = restClient.post()
                .uri(reg.getProviderDetails().getTokenUri())
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .accept(MediaType.APPLICATION_JSON);
        ClientAuthenticationMethod method = reg.getClientAuthenticationMethod();
        if (ClientAuthenticationMethod.CLIENT_SECRET_POST.equals(method)) {
            form.add("client_id", reg.getClientId());
            form.add("client_secret", reg.getClientSecret());
        } else if (ClientAuthenticationMethod.NONE.equals(method)) {
            form.add("client_id", reg.getClientId());
        } else {
            req.headers(h -> h.setBasicAuth(reg.getClientId(), reg.getClientSecret(),
                    java.nio.charset.StandardCharsets.UTF_8));
        }
        return req.body(form).retrieve().body(MAP_TYPE);
    }
}
