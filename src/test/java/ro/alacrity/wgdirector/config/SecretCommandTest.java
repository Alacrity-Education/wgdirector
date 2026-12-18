package ro.alacrity.wgdirector.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;

import org.junit.jupiter.api.Test;

class SecretCommandTest {

    @Test
    void returnsTrimmedOutput() {
        assertThat(SecretCommand.run("echo '  s3cret  '", Duration.ofSeconds(5))).isEqualTo("s3cret");
    }

    @Test
    void failsOnNonZeroExitAndEmptyOutput() {
        assertThatThrownBy(() -> SecretCommand.run("exit 3", Duration.ofSeconds(5)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("status 3");
        assertThatThrownBy(() -> SecretCommand.run("true", Duration.ofSeconds(5)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("no output");
    }

    @Test
    void failsWhenOutputExceedsLimit() {
        assertThatThrownBy(() -> SecretCommand.run("yes | head -c 70000", Duration.ofSeconds(10)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("exceeds");
    }

    @Test
    void outputJustUnderLimitIsAccepted() {
        assertThat(SecretCommand.run("head -c 60000 /dev/zero | tr '\\0' a", Duration.ofSeconds(10))).hasSize(60000);
    }

    @Test
    void timeoutKillsProcessTree() throws Exception {
        long start = System.nanoTime();
        assertThatThrownBy(() -> SecretCommand.run("sleep 5; echo x", Duration.ofMillis(200)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("timed out");
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(3));
    }

    @Test
    void backgroundChildHoldingPipeIsNotWaitedFor() {
        long start = System.nanoTime();
        assertThatThrownBy(() -> SecretCommand.run("(sleep 30 &) ; echo secret", Duration.ofSeconds(5)))
                .isInstanceOf(IllegalStateException.class);
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(5));
    }
}
