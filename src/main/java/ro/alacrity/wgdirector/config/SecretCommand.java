package ro.alacrity.wgdirector.config;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Runs a configured shell command (e.g. {@code curl -fsS https://vault/...}) and returns its trimmed
 * stdout. Used to obtain router passwords / API tokens. The output is never logged.
 */
public final class SecretCommand {

    private static final int MAX_OUTPUT = 64 * 1024;

    private SecretCommand() {
    }

    /** Kills the process and all its descendants (the shell may have spawned children). */
    private static void killTree(Process p) {
        p.toHandle().descendants().forEach(ProcessHandle::destroyForcibly);
        p.destroyForcibly();
    }

    public static String run(String command, Duration timeout) {
        if (command == null || command.isBlank()) {
            throw new IllegalArgumentException("empty secret command");
        }
        ProcessBuilder pb = new ProcessBuilder(List.of("/bin/sh", "-c", command));
        pb.redirectError(ProcessBuilder.Redirect.DISCARD);
        pb.redirectInput(ProcessBuilder.Redirect.from(new java.io.File("/dev/null")));
        Process p;
        try {
            p = pb.start();
        } catch (IOException e) {
            throw new IllegalStateException("could not start secret command", e);
        }
        try (InputStream in = p.getInputStream()) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            AtomicBoolean tooLarge = new AtomicBoolean();
            Thread reader = Thread.ofVirtual().start(() -> {
                try {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        if (out.size() + n > MAX_OUTPUT) {
                            tooLarge.set(true);
                            killTree(p); // stop a runaway producer right away
                            return;
                        }
                        out.write(buf, 0, n);
                    }
                } catch (IOException ignored) {
                    // process killed
                }
            });
            if (!p.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
                killTree(p);
                throw new IllegalStateException("secret command timed out after " + timeout);
            }
            reader.join(1000);
            if (reader.isAlive()) {
                // a background child may still hold the pipe open; do not trust partial output
                killTree(p);
                throw new IllegalStateException("secret command output was not closed in time");
            }
            if (tooLarge.get()) {
                throw new IllegalStateException("secret command output exceeds " + MAX_OUTPUT + " bytes");
            }
            if (p.exitValue() != 0) {
                throw new IllegalStateException("secret command exited with status " + p.exitValue());
            }
            String value = out.toString(StandardCharsets.UTF_8).trim();
            if (value.isEmpty()) {
                throw new IllegalStateException("secret command produced no output");
            }
            return value;
        } catch (InterruptedException e) {
            killTree(p);
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted while running secret command", e);
        } catch (IOException e) {
            throw new IllegalStateException("failed reading secret command output", e);
        }
    }
}
