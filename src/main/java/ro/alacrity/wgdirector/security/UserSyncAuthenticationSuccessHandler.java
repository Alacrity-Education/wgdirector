package ro.alacrity.wgdirector.security;

import java.io.IOException;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;

/** Syncs the user (and refresh token) to the DB after login, then redirects to the saved request. */
public class UserSyncAuthenticationSuccessHandler implements AuthenticationSuccessHandler {

    private static final Logger log = LoggerFactory.getLogger(UserSyncAuthenticationSuccessHandler.class);

    private final UserSyncService sync;
    private final OAuth2AuthorizedClientRepository clients;
    private final SavedRequestAwareAuthenticationSuccessHandler delegate = new SavedRequestAwareAuthenticationSuccessHandler();

    public UserSyncAuthenticationSuccessHandler(UserSyncService sync, OAuth2AuthorizedClientRepository clients) {
        this.sync = sync;
        this.clients = clients;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                        Authentication authentication) throws IOException, ServletException {
        if (authentication instanceof OAuth2AuthenticationToken token && token.getPrincipal() instanceof OidcUser user) {
            String refresh = null;
            OAuth2AuthorizedClient client = clients.loadAuthorizedClient(
                    token.getAuthorizedClientRegistrationId(), authentication, request);
            if (client != null && client.getRefreshToken() != null) {
                refresh = client.getRefreshToken().getTokenValue();
            }
            try {
                sync.sync(user, refresh);
            } catch (RuntimeException e) {
                // Never leak details; login still proceeds with the in-session identity.
                log.error("Failed to sync user after login: {}", e.toString());
            }
        }
        delegate.onAuthenticationSuccess(request, response, authentication);
    }
}
