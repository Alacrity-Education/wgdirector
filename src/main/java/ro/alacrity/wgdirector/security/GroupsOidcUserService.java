package ro.alacrity.wgdirector.security;

import java.util.LinkedHashSet;
import java.util.Set;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.util.StringUtils;

/**
 * Loads the OIDC user (ID token, plus userinfo when the default service fetches it) and replaces the
 * IdP-provided authorities with ROLE_USER / ROLE_ADMIN derived from the configured groups claim.
 */
public class GroupsOidcUserService extends OidcUserService {

    private final GroupMapper mapper;

    public GroupsOidcUserService(GroupMapper mapper) {
        this.mapper = mapper;
    }

    @Override
    public OidcUser loadUser(OidcUserRequest request) throws OAuth2AuthenticationException {
        OidcUser loaded = super.loadUser(request);
        return map(loaded, request.getClientRegistration().getProviderDetails()
                .getUserInfoEndpoint().getUserNameAttributeName());
    }

    OidcUser map(OidcUser loaded, String nameAttribute) {
        Set<String> groups = mapper.groupsFrom(loaded.getIdToken().getClaims(),
                loaded.getUserInfo() != null ? loaded.getUserInfo().getClaims() : null,
                loaded.getAttributes());
        Set<GrantedAuthority> authorities = new LinkedHashSet<>(mapper.authorities(groups));
        String key = StringUtils.hasText(nameAttribute) && loaded.getAttributes().containsKey(nameAttribute)
                ? nameAttribute : "sub";
        return new DefaultOidcUser(authorities, loaded.getIdToken(), loaded.getUserInfo(), key);
    }
}
