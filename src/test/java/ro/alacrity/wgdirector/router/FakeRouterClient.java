package ro.alacrity.wgdirector.router;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

/**
 * In-memory RouterClient for tests. Each menu path is a list of attribute maps with a generated ".id" (e.g. "*1A").
 * Commands for {@link #execute} are answered by handlers registered with {@link #onExecute}.
 * Set {@link #failOnAdd} to a path to simulate a router error when adding to that menu.
 */
public class FakeRouterClient implements RouterClient {

    private final Map<String, List<Map<String, String>>> menus = new LinkedHashMap<>();
    private final Map<String, Function<Map<String, String>, List<Map<String, String>>>> commands = new LinkedHashMap<>();
    private final AtomicInteger ids = new AtomicInteger(0x10);
    public volatile String failOnAdd;
    public volatile boolean unreachable;

    public synchronized List<Map<String, String>> menu(String path) {
        return menus.computeIfAbsent(path, k -> new ArrayList<>());
    }

    public void onExecute(String command, Function<Map<String, String>, List<Map<String, String>>> handler) {
        commands.put(command, handler);
    }

    private void check() {
        if (unreachable) {
            throw new RouterException("router unreachable (fake)");
        }
    }

    @Override
    public synchronized List<Map<String, String>> print(String path) {
        check();
        return menu(path).stream().map(m -> (Map<String, String>) new LinkedHashMap<>(m)).toList();
    }

    @Override
    public synchronized List<Map<String, String>> print(String path, Map<String, String> query) {
        check();
        return print(path).stream()
                .filter(m -> query.entrySet().stream().allMatch(e -> e.getValue().equals(m.get(e.getKey()))))
                .toList();
    }

    @Override
    public synchronized String add(String path, Map<String, String> attributes) {
        check();
        if (path.equals(failOnAdd)) {
            throw new RouterException("failure: simulated error on add to " + path);
        }
        Map<String, String> item = new LinkedHashMap<>();
        String id = "*" + Integer.toHexString(ids.getAndIncrement()).toUpperCase();
        item.put(".id", id);
        item.putAll(attributes);
        menu(path).add(item);
        return id;
    }

    @Override
    public synchronized void set(String path, String id, Map<String, String> attributes) {
        check();
        Map<String, String> item = menu(path).stream().filter(m -> id.equals(m.get(".id"))).findFirst()
                .orElseThrow(() -> new RouterException("no such item " + id));
        item.putAll(attributes);
    }

    @Override
    public synchronized void remove(String path, String id) {
        check();
        if (!menu(path).removeIf(m -> id.equals(m.get(".id")))) {
            throw new RouterException("no such item " + id);
        }
    }

    @Override
    public List<Map<String, String>> execute(String command, Map<String, String> arguments, Duration timeout) {
        check();
        var handler = commands.get(command);
        if (handler == null) {
            throw new RouterException("no such command " + command);
        }
        return handler.apply(arguments);
    }
}
