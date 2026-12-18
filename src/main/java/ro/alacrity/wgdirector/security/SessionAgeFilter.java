package ro.alacrity.wgdirector.security;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;

import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

/**
 * Enforces an absolute session lifetime (not idle-based): once the session is older than
 * {@code maxAge} it is invalidated, forcing a fresh OIDC login. GET requests are redirected to "/"
 * (which re-triggers login); anything else gets 401.
 */
public class SessionAgeFilter extends OncePerRequestFilter {

    private final Duration maxAge;
    private final Clock clock;

    public SessionAgeFilter(Duration maxAge, Clock clock) {
        this.maxAge = maxAge;
        this.clock = clock;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        HttpSession session = request.getSession(false);
        if (session != null && clock.millis() - session.getCreationTime() > maxAge.toMillis()) {
            session.invalidate();
            SecurityContextHolder.clearContext();
            if ("GET".equals(request.getMethod())) {
                response.sendRedirect(request.getContextPath() + "/");
            } else {
                response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
            }
            return;
        }
        chain.doFilter(request, response);
    }
}
