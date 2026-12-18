package ro.alacrity.wgdirector.router.api;

import java.time.Duration;
import java.util.function.LongSupplier;

import org.springframework.stereotype.Component;

import ro.alacrity.wgdirector.config.SecretCommand;
import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.router.RouterException;

/**
 * Resolves the router login: configured value first, otherwise the configured command whose
 * output is cached for {@code credentialsCacheTtl}. Values are never logged.
 */
@Component
public class RouterCredentialsProvider {

    /** Immutable username/password pair; toString hides the password. */
    public record Credentials(String username, String password) {
        @Override
        public String toString() {
            return "Credentials[username=" + username + ", password=***]";
        }
    }

    private final WgDirectorProperties.Router cfg;
    private final LongSupplier nanoClock;
    private Credentials cached;
    private long cachedAtNanos;

    @org.springframework.beans.factory.annotation.Autowired
    public RouterCredentialsProvider(WgDirectorProperties props) {
        this(props, System::nanoTime);
    }

    RouterCredentialsProvider(WgDirectorProperties props, LongSupplier nanoClock) {
        this.cfg = props.router();
        this.nanoClock = nanoClock;
    }

    public synchronized Credentials get() {
        long now = nanoClock.getAsLong();
        Duration ttl = cfg.credentialsCacheTtl();
        if (cached != null && now - cachedAtNanos < ttl.toNanos()) {
            return cached;
        }
        String user = resolve(cfg.username(), cfg.usernameCommand(), "username");
        String pass = resolve(cfg.password(), cfg.passwordCommand(), "password");
        cached = new Credentials(user, pass);
        cachedAtNanos = now;
        return cached;
    }

    /** Drop cached credentials (e.g. after a failed login) so the next call re-runs the commands. */
    public synchronized void invalidate() {
        cached = null;
    }

    private String resolve(String value, String command, String what) {
        if (value != null && !value.isEmpty()) {
            return value;
        }
        if (command == null || command.isBlank()) {
            throw new RouterException("router " + what + " is not configured (set value or " + what + "Command)");
        }
        try {
            Duration timeout = cfg.commandTimeout();
            return SecretCommand.run(command, timeout);
        } catch (RuntimeException e) {
            // message of SecretCommand exceptions never contains the secret
            throw new RouterException("could not obtain router " + what + " via command: " + e.getMessage());
        }
    }

}
