package ro.alacrity.wgdirector.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandlerImpl;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.header.writers.StaticHeadersWriter;

import ro.alacrity.wgdirector.config.WgDirectorProperties;

/** Web security: OIDC login, role-based access, CSRF, hardened headers. */
@Configuration
public class SecurityConfig {

    static final String CSP = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            + "frame-ancestors 'none'; form-action 'self'; base-uri 'self'; object-src 'none'";

    @Bean
    public GroupMapper groupMapper(WgDirectorProperties props) {
        return new GroupMapper(props.security());
    }

    @Bean
    public GroupsOidcUserService groupsOidcUserService(GroupMapper mapper) {
        return new GroupsOidcUserService(mapper);
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http, WgDirectorProperties props,
                                                   GroupsOidcUserService oidcUserService,
                                                   UserSyncService userSyncService,
                                                   CurrentUserProvider currentUsers,
                                                   OAuth2AuthorizedClientRepository authorizedClients,
                                                   ClientRegistrationRepository registrations) throws Exception {
        String registrationId = props.security().registrationId();
        String loginUrl = "/oauth2/authorization/" + registrationId;

        OidcClientInitiatedLogoutSuccessHandler logoutHandler = new OidcClientInitiatedLogoutSuccessHandler(registrations);
        logoutHandler.setPostLogoutRedirectUri("{baseUrl}/");

        AccessDeniedHandlerImpl accessDenied = new AccessDeniedHandlerImpl();
        accessDenied.setErrorPage("/access-denied");

        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/actuator/health/**", "/actuator/health", "/css/**", "/js/**", "/fonts/**", "/img/**",
                        "/favicon.ico", "/favicon.svg", "/apple-touch-icon.png", "/error").permitAll()
                // Session authority AND live (DB-backed) admin flag must both hold.
                .requestMatchers("/admin/**").access((authentication, ctx) -> new AuthorizationDecision(
                        authentication.get().getAuthorities().stream()
                                .anyMatch(a -> GroupMapper.ROLE_ADMIN.equals(a.getAuthority()))
                                && currentUsers.current().map(CurrentUser::admin).orElse(false)))
                .anyRequest().authenticated())
            .oauth2Login(o -> o
                .loginPage(loginUrl)
                .userInfoEndpoint(u -> u.oidcUserService(oidcUserService))
                .successHandler(new UserSyncAuthenticationSuccessHandler(userSyncService, authorizedClients)))
            .exceptionHandling(e -> e
                .authenticationEntryPoint(new LoginUrlAuthenticationEntryPoint(loginUrl))
                .accessDeniedHandler(accessDenied))
            .logout(l -> l
                .logoutUrl("/logout")
                .logoutSuccessHandler(logoutHandler)
                .invalidateHttpSession(true)
                .deleteCookies("JSESSIONID"))
            .addFilterBefore(new SessionAgeFilter(props.security().maxSessionAge(), java.time.Clock.systemUTC()),
                    AuthorizationFilter.class)
            .sessionManagement(s -> s.sessionFixation(f -> f.changeSessionId()))
            .csrf(Customizer.withDefaults())
            .headers(h -> h
                .contentSecurityPolicy(c -> c.policyDirectives(CSP))
                .httpStrictTransportSecurity(hsts -> hsts.includeSubDomains(true).maxAgeInSeconds(31536000))
                .frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
                .referrerPolicy(r -> r.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.SAME_ORIGIN))
                .contentTypeOptions(Customizer.withDefaults())
                .addHeaderWriter(new StaticHeadersWriter("Permissions-Policy",
                        "camera=(), microphone=(), geolocation=()")));
        return http.build();
    }
}
