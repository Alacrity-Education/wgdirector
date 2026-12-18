package ro.alacrity.wgdirector.router.api;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BiConsumer;

/** Minimal RouterOS API server on a local port. The handler receives each sentence and a reply function. */
final class FakeRouterOsServer implements AutoCloseable {

    interface Replier {
        /** Send a reply sentence; the .tag of the request is appended automatically. */
        void send(String... words) throws IOException;
    }

    interface Handler {
        void handle(List<String> sentence, Replier reply) throws IOException;
    }

    final ServerSocket server;
    final List<List<String>> received = new CopyOnWriteArrayList<>();
    volatile int connections;
    private final Handler handler;
    private final Thread thread;

    FakeRouterOsServer(Handler handler) throws IOException {
        this.handler = handler;
        this.server = new ServerSocket(0, 5, java.net.InetAddress.getLoopbackAddress());
        this.thread = Thread.ofVirtual().start(this::acceptLoop);
    }

    int port() {
        return server.getLocalPort();
    }

    private void acceptLoop() {
        try {
            while (!server.isClosed()) {
                Socket s = server.accept();
                connections++;
                Thread.ofVirtual().start(() -> serve(s));
            }
        } catch (IOException ignored) {
            // closed
        }
    }

    private void serve(Socket s) {
        try (s) {
            InputStream in = s.getInputStream();
            OutputStream out = s.getOutputStream();
            while (true) {
                List<String> sentence = ApiWireCodec.readSentence(in);
                received.add(sentence);
                String tag = sentence.stream().filter(w -> w.startsWith(".tag=")).findFirst().orElse(null);
                Replier r = words -> {
                    java.util.ArrayList<String> l = new java.util.ArrayList<>(List.of(words));
                    if (tag != null) {
                        l.add(tag);
                    }
                    synchronized (out) {
                        ApiWireCodec.writeSentence(out, l);
                    }
                };
                if (sentence.get(0).equals("/login")) {
                    if (sentence.contains("=password=good")) {
                        r.send("!done");
                    } else {
                        r.send("!trap", "=message=invalid user name or password (6)");
                        r.send("!done");
                    }
                } else {
                    handler.handle(sentence, r);
                }
            }
        } catch (IOException ignored) {
            // client went away
        }
    }

    @Override
    public void close() throws IOException {
        server.close();
    }
}
