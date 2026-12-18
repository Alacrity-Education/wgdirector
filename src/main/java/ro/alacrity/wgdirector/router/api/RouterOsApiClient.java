package ro.alacrity.wgdirector.router.api;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import jakarta.annotation.PreDestroy;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.router.RouterClient;
import ro.alacrity.wgdirector.router.RouterException;

/**
 * RouterOS binary API client over a single persistent (lazily opened) connection guarded by a lock.
 * Every command carries a {@code .tag}; replies with another tag are ignored. Only idempotent
 * {@code print} calls are transparently retried once after an I/O error.
 */
@Component
public class RouterOsApiClient implements RouterClient {

    private static final Logger log = LoggerFactory.getLogger(RouterOsApiClient.class);
    private static final AtomicBoolean TRUST_ALL_WARNED = new AtomicBoolean();

    private final WgDirectorProperties.Router cfg;
    private final RouterCredentialsProvider credentials;
    private final ReentrantLock lock = new ReentrantLock();

    private Socket socket;
    private InputStream in;
    private OutputStream out;
    private long tagCounter;
    /** =ret= value of the most recent !done (guarded by lock). */
    private String lastRet;

    public RouterOsApiClient(WgDirectorProperties props, RouterCredentialsProvider credentials) {
        this.cfg = props.router();
        this.credentials = credentials;
        if ((!cfg.tls() || !cfg.tlsVerify())) {
            if (!cfg.allowInsecure()) {
                throw new IllegalStateException("Insecure RouterOS API connection refused: tls=" + cfg.tls()
                        + ", tls-verify=" + cfg.tlsVerify() + ". Router credentials and WireGuard keys would be sent "
                        + "unprotected. Enable wgdirector.router.tls and wgdirector.router.tls-verify, or set "
                        + "wgdirector.router.allow-insecure=true (development only).");
            }
            log.warn("Running with an INSECURE RouterOS API connection (tls={}, tls-verify={}) because "
                    + "wgdirector.router.allow-insecure=true; do not use this in production", cfg.tls(), cfg.tlsVerify());
        }
    }

    // ---- RouterClient ----

    @Override
    public List<Map<String, String>> print(String path) {
        return print(path, Map.of());
    }

    @Override
    public List<Map<String, String>> print(String path, Map<String, String> query) {
        List<String> words = new ArrayList<>();
        words.add(command(path, "print"));
        query.forEach((k, v) -> words.add("?" + checkKey(k) + "=" + v));
        return call(words, cfg.readTimeout(), true);
    }

    @Override
    public String add(String path, Map<String, String> attributes) {
        List<String> words = new ArrayList<>();
        words.add(command(path, "add"));
        attributes.forEach((k, v) -> words.add("=" + checkKey(k) + "=" + v));
        lock.lock();
        try {
            call(words, cfg.readTimeout(), false);
            if (lastRet == null) {
                throw new RouterException("router did not return an id for add " + path);
            }
            return lastRet;
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void set(String path, String id, Map<String, String> attributes) {
        List<String> words = new ArrayList<>();
        words.add(command(path, "set"));
        words.add("=.id=" + id);
        attributes.forEach((k, v) -> words.add("=" + checkKey(k) + "=" + v));
        call(words, cfg.readTimeout(), false);
    }

    @Override
    public void remove(String path, String id) {
        call(List.of(command(path, "remove"), "=.id=" + id), cfg.readTimeout(), false);
    }

    @Override
    public List<Map<String, String>> execute(String command, Map<String, String> arguments, Duration timeout) {
        List<String> words = new ArrayList<>();
        words.add(checkCommand(command));
        arguments.forEach((k, v) -> words.add("=" + checkKey(k) + "=" + v));
        return call(words, timeout, false);
    }

    @PreDestroy
    public void close() {
        lock.lock();
        try {
            closeQuietly();
        } finally {
            lock.unlock();
        }
    }

    // ---- core ----

    private List<Map<String, String>> call(List<String> words, Duration timeout, boolean retryable) {
        lock.lock();
        try {
            try {
                return roundTrip(words, timeout);
            } catch (IOException e) {
                closeQuietly();
                if (e instanceof ApiWireCodec.ReplyLimitException) {
                    throw new RouterException("router reply exceeded size limits, connection dropped: " + e.getMessage(), e);
                }
                if (retryable && !(e instanceof SocketTimeoutException)) {
                    log.debug("router connection failed ({}), reconnecting once", e.toString());
                    try {
                        return roundTrip(words, timeout);
                    } catch (IOException e2) {
                        closeQuietly();
                        throw new RouterException("router I/O error: " + e2.getMessage(), e2);
                    }
                }
                if (e instanceof SocketTimeoutException) {
                    throw new RouterException("router command timed out after " + timeout + ": " + words.get(0), e);
                }
                throw new RouterException("router I/O error: " + e.getMessage(), e);
            }
        } finally {
            lock.unlock();
        }
    }

    /** Send one command and collect replies; may throw IOException (caller handles reconnect). */
    private List<Map<String, String>> roundTrip(List<String> words, Duration timeout) throws IOException {
        ensureConnected();
        return send(words, timeout);
    }

    private List<Map<String, String>> send(List<String> words, Duration timeout) throws IOException {
        String tag = Long.toString(++tagCounter);
        List<String> sentence = new ArrayList<>(words);
        sentence.add(".tag=" + tag);
        if (log.isDebugEnabled()) {
            log.debug("router >> {}", mask(sentence));
        }
        long deadline = System.nanoTime() + timeout.toNanos();
        socket.setSoTimeout(timeoutMillis(timeout));
        ApiWireCodec.writeSentence(out, sentence);

        List<Map<String, String>> result = new ArrayList<>();
        long[] budget = {ApiWireCodec.MAX_REPLY};
        lastRet = null;
        String trapMessage = null;
        String trapCategory = null;
        while (true) {
            // overall deadline across streamed replies (e.g. ping); on expiry the connection is dropped
            long remainingMs = (deadline - System.nanoTime()) / 1_000_000L;
            if (remainingMs <= 0) {
                throw new SocketTimeoutException("deadline exceeded");
            }
            socket.setSoTimeout((int) Math.min(remainingMs, Integer.MAX_VALUE));
            List<String> reply = ApiWireCodec.readSentence(in, budget);
            if (reply.isEmpty()) {
                continue;
            }
            Map<String, String> attrs = parseAttributes(reply, tag);
            if (attrs == null) {
                continue; // reply to some other (stale) command
            }
            String type = reply.get(0);
            if (log.isDebugEnabled()) {
                log.debug("router << {}", mask(reply));
            }
            switch (type) {
                case "!re" -> result.add(attrs);
                case "!empty" -> { }
                case "!trap" -> {
                    if (trapMessage == null) {
                        trapMessage = attrs.getOrDefault("message", "router returned an error");
                        trapCategory = attrs.get("category");
                    }
                    // keep reading until !done so the connection stays in sync
                }
                case "!done" -> {
                    if (trapMessage != null) {
                        throw new RouterException(trapMessage
                                + (trapCategory != null ? " (category " + trapCategory + ")" : ""));
                    }
                    lastRet = attrs.get("ret");
                    return result;
                }
                case "!fatal" -> {
                    closeQuietly();
                    throw new RouterException("router closed the connection: "
                            + (reply.size() > 1 ? reply.get(1) : "fatal error"));
                }
                default -> log.debug("ignoring unexpected reply type {}", type);
            }
        }
    }

    /** Returns null when the sentence carries a different .tag than expected. */
    private static Map<String, String> parseAttributes(List<String> reply, String tag) {
        Map<String, String> attrs = new LinkedHashMap<>();
        String replyTag = null;
        for (int i = 1; i < reply.size(); i++) {
            String w = reply.get(i);
            if (w.startsWith(".tag=")) {
                replyTag = w.substring(5);
            } else if (w.startsWith("=")) {
                int eq = w.indexOf('=', 1);
                if (eq < 0) {
                    attrs.put(w.substring(1), "");
                } else {
                    attrs.put(w.substring(1, eq), w.substring(eq + 1));
                }
            }
        }
        if (replyTag != null && !replyTag.equals(tag)) {
            return null;
        }
        return attrs;
    }

    // ---- connection management ----

    private void ensureConnected() throws IOException {
        if (socket != null && !socket.isClosed()) {
            return;
        }
        WgDirectorProperties.Router c = cfg;
        Socket raw = new Socket();
        try {
            raw.connect(new InetSocketAddress(c.host(), c.port()), timeoutMillis(c.connectTimeout()));
            raw.setSoTimeout(timeoutMillis(c.readTimeout()));
            raw.setTcpNoDelay(true);
            Socket s = raw;
            if (c.tls()) {
                SSLSocket ssl = (SSLSocket) sslContext().getSocketFactory().createSocket(raw, c.host(), c.port(), true);
                if (c.tlsVerify()) {
                    SSLParameters p = ssl.getSSLParameters();
                    p.setEndpointIdentificationAlgorithm("HTTPS");
                    ssl.setSSLParameters(p);
                }
                ssl.startHandshake();
                s = ssl;
            }
            socket = s;
            in = new BufferedInputStream(s.getInputStream());
            out = new BufferedOutputStream(s.getOutputStream());
            login();
        } catch (IOException | RuntimeException e) {
            closeQuietly();
            try {
                raw.close();
            } catch (IOException ignored) {
                // ignore
            }
            throw e;
        }
    }

    private void login() throws IOException {
        RouterCredentialsProvider.Credentials cr = credentials.get();
        try {
            send(List.of("/login", "=name=" + cr.username(), "=password=" + cr.password()), cfg.readTimeout());
        } catch (RouterException e) {
            credentials.invalidate();
            closeQuietly();
            throw new RouterException("router login failed: " + e.getMessage(), e);
        }
    }

    private void closeQuietly() {
        Socket s = socket;
        socket = null;
        in = null;
        out = null;
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
                // ignore
            }
        }
    }

    private SSLContext sslContext() throws IOException {
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            if (!cfg.tlsVerify()) {
                if (TRUST_ALL_WARNED.compareAndSet(false, true)) {
                    log.warn("RouterOS API TLS certificate verification is DISABLED (wgdirector.router.tls-verify=false)");
                }
                ctx.init(null, new TrustManager[] {new TrustAll()}, new SecureRandom());
                return ctx;
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            String pem = cfg.tlsTrustCertificate();
            if (pem == null || pem.isBlank()) {
                tmf.init((KeyStore) null);
            } else {
                KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
                ks.load(null, null);
                try (InputStream is = Files.newInputStream(Path.of(pem))) {
                    Collection<? extends Certificate> certs = CertificateFactory.getInstance("X.509").generateCertificates(is);
                    int i = 0;
                    for (Certificate c : certs) {
                        ks.setCertificateEntry("router-" + i++, c);
                    }
                }
                tmf.init(ks);
            }
            ctx.init(null, tmf.getTrustManagers(), new SecureRandom());
            return ctx;
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("could not set up TLS: " + e.getMessage(), e);
        }
    }

    private static final class TrustAll implements X509TrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) { }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) { }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    // ---- helpers ----

    private static int timeoutMillis(Duration d) {
        long ms = d == null ? 0 : d.toMillis();
        return (int) Math.max(1, Math.min(ms, Integer.MAX_VALUE));
    }

    private static String command(String path, String verb) {
        String p = checkCommand(path);
        return (p.endsWith("/") ? p.substring(0, p.length() - 1) : p) + "/" + verb;
    }

    private static String checkCommand(String c) {
        if (c == null || !c.startsWith("/") || c.chars().anyMatch(ch -> ch < 0x21 || ch == '=')) {
            throw new IllegalArgumentException("invalid router command/path");
        }
        return c;
    }

    private static String checkKey(String k) {
        if (k == null || k.isEmpty() || k.chars().anyMatch(ch -> ch == '=' || ch < 0x20)) {
            throw new IllegalArgumentException("invalid attribute name");
        }
        return k;
    }

    /** Copy of the sentence with secret values replaced for logging. */
    static List<String> mask(List<String> words) {
        List<String> r = new ArrayList<>(words.size());
        for (String w : words) {
            if (w.startsWith("=password=") || w.startsWith("=private-key=") || w.startsWith("=preshared-key=")
                    || w.startsWith("=secret=")) {
                r.add(w.substring(0, w.indexOf('=', 1) + 1) + "***");
            } else {
                r.add(w);
            }
        }
        return r;
    }
}
