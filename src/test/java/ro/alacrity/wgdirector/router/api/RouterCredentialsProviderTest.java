package ro.alacrity.wgdirector.router.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.router.RouterException;

class RouterCredentialsProviderTest {

    private static WgDirectorProperties props(String user, String pass, String userCmd, String passCmd) {
        var r = new WgDirectorProperties.Router("h", 8728, false, true, null, user, pass, passCmd, userCmd,
                Duration.ofSeconds(5), Duration.ofSeconds(1), Duration.ofSeconds(1), Duration.ofMinutes(10),
                "vpn", 1, 2, "wgdir-", 1420, false);
        return new WgDirectorProperties(null, null, r, null, null, null);
    }

    @Test
    void configValuesWin() {
        var c = new RouterCredentialsProvider(props("u", "p", "echo x", "echo y")).get();
        assertThat(c.username()).isEqualTo("u");
        assertThat(c.password()).isEqualTo("p");
        assertThat(c.toString()).doesNotContain("p]");
    }

    @Test
    void commandsAreCachedUntilTtlOrInvalidate() {
        AtomicLong clock = new AtomicLong();
        var p = new RouterCredentialsProvider(props(null, null, "echo bob", "echo $RANDOM$$"), clock::get);
        var first = p.get();
        assertThat(first.username()).isEqualTo("bob");
        assertThat(p.get()).isSameAs(first);
        clock.addAndGet(Duration.ofMinutes(11).toNanos());
        assertThat(p.get()).isNotSameAs(first);
        var second = p.get();
        p.invalidate();
        assertThat(p.get()).isNotSameAs(second);
    }

    @Test
    void missingOrFailingCommand() {
        assertThatThrownBy(() -> new RouterCredentialsProvider(props(null, "p", null, null)).get())
                .isInstanceOf(RouterException.class);
        assertThatThrownBy(() -> new RouterCredentialsProvider(props("u", null, null, "exit 3")).get())
                .isInstanceOf(RouterException.class).hasMessageContaining("password");
    }
}
