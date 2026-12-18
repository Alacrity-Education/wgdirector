package ro.alacrity.wgdirector.web;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

/** Minimal security for web slice tests: everything requires authentication, CSRF is active. */
@TestConfiguration
@org.springframework.boot.context.properties.EnableConfigurationProperties(ro.alacrity.wgdirector.config.WgDirectorProperties.class)
class WebTestSecurityConfig {
    @Bean
    SecurityFilterChain testChain(HttpSecurity http) {
        http.authorizeHttpRequests(a -> a.anyRequest().authenticated());
        return http.build();
    }
}
