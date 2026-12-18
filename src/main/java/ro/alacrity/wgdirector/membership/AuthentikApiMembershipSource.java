package ro.alacrity.wgdirector.membership;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import ro.alacrity.wgdirector.config.SecretCommand;
import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.AppUser;

/** Looks up groups through the Authentik admin API (GET /api/v3/core/users/?username=...). */
@Component
@ConditionalOnProperty(name = "wgdirector.membership.source", havingValue = "authentik-api")
public class AuthentikApiMembershipSource implements MembershipSource {

    private static final ParameterizedTypeReference<Map<String, Object>> MAP_TYPE = new ParameterizedTypeReference<>() { };
    private static final java.time.Duration TOKEN_COMMAND_TIMEOUT = java.time.Duration.ofSeconds(30);

    private final WgDirectorProperties.Membership.Authentik cfg;
    private static final java.time.Duration TOKEN_TTL = java.time.Duration.ofMinutes(10);

    private final RestClient restClient;
    private final java.util.function.Function<String, String> commandRunner;
    private final java.time.Clock clock;
    private String cachedToken;
    private java.time.Instant cachedUntil = java.time.Instant.MIN;

    @org.springframework.beans.factory.annotation.Autowired
    public AuthentikApiMembershipSource(WgDirectorProperties props, RestClient.Builder builder) {
        this(props, builder, cmd -> SecretCommand.run(cmd, TOKEN_COMMAND_TIMEOUT), java.time.Clock.systemUTC());
    }

    /** Test seam: custom command runner and clock. */
    AuthentikApiMembershipSource(WgDirectorProperties props, RestClient.Builder builder,
            java.util.function.Function<String, String> commandRunner, java.time.Clock clock) {
        this.commandRunner = commandRunner;
        this.clock = clock;
        this.cfg = props.membership().authentik();
        if (cfg.baseUrl() == null || cfg.baseUrl().isBlank()) {
            throw new IllegalStateException("wgdirector.membership.authentik.base-url is required for source authentik-api");
        }
        String base = cfg.baseUrl().replaceAll("/+$", "");
        this.restClient = builder.baseUrl(base).build();
    }

    @Override
    public Optional<Set<String>> currentGroups(AppUser user) {
        String token = resolveToken();
        Map<String, Object> body;
        try {
            body = restClient.get()
                    .uri("/api/v3/core/users/?username={u}", user.getUsername())
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .accept(MediaType.APPLICATION_JSON)
                    .retrieve().body(MAP_TYPE);
        } catch (RestClientException e) {
            invalidateToken(); // may have been revoked/rotated: fetch a fresh one next time
            throw new MembershipLookupException("authentik API lookup failed", e);
        }
        if (body == null || !(body.get("results") instanceof List<?> results)) {
            throw new MembershipLookupException("unexpected authentik response", null);
        }
        for (Object r : results) {
            if (r instanceof Map<?, ?> u && user.getUsername().equals(u.get("username"))) {
                if (!Boolean.TRUE.equals(u.get("is_active"))) {
                    return Optional.empty();
                }
                Set<String> groups = new LinkedHashSet<>();
                if (u.get("groups_obj") instanceof List<?> gl) {
                    for (Object g : gl) {
                        if (g instanceof Map<?, ?> gm && gm.get("name") instanceof String name && !name.isBlank()) {
                            groups.add(name);
                        }
                    }
                }
                return Optional.of(groups);
            }
        }
        return Optional.empty();
    }

    private synchronized void invalidateToken() {
        cachedToken = null;
        cachedUntil = java.time.Instant.MIN;
    }

    private synchronized String resolveToken() {
        if (cfg.token() != null && !cfg.token().isBlank()) {
            return cfg.token();
        }
        if (cfg.tokenCommand() != null && !cfg.tokenCommand().isBlank()) {
            java.time.Instant now = clock.instant();
            if (cachedToken != null && now.isBefore(cachedUntil)) {
                return cachedToken;
            }
            try {
                String t = commandRunner.apply(cfg.tokenCommand());
                if (t == null || t.isBlank()) {
                    throw new IllegalStateException("token command printed nothing");
                }
                cachedToken = t;
                cachedUntil = now.plus(TOKEN_TTL);
                return t;
            } catch (RuntimeException e) {
                throw new MembershipLookupException("could not obtain authentik API token", e);
            }
        }
        throw new MembershipLookupException("no authentik API token configured", null);
    }
}
