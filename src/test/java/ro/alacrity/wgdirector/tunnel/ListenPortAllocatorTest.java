package ro.alacrity.wgdirector.tunnel;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import ro.alacrity.wgdirector.domain.TunnelRepository;
import ro.alacrity.wgdirector.router.FakeRouterClient;
import ro.alacrity.wgdirector.router.RouterPaths;

class ListenPortAllocatorTest {

    TunnelRepository repo = mock(TunnelRepository.class);
    FakeRouterClient router = new FakeRouterClient();
    ListenPortAllocator allocator = new ListenPortAllocator(repo, TestSupport.props(10, 51820, 51823), router);

    @Test
    void skipsPortsReservedInDbAndUsedOnRouter() {
        var t = TestSupport.tunnel(1, "0A01", "alice");
        t.setListenPort(51820);
        when(repo.findAll()).thenReturn(List.of(t));
        router.add(RouterPaths.WIREGUARD, Map.of("name", "manual-wg", "listen-port", "51821"));
        assertThat(allocator.allocate()).isEqualTo(51822);
    }

    @Test
    void exhaustedRangeAndUnreachableRouterFail() {
        when(repo.findAll()).thenReturn(List.of());
        for (int p = 51820; p <= 51823; p++) {
            router.add(RouterPaths.WIREGUARD, Map.of("name", "w" + p, "listen-port", Integer.toString(p)));
        }
        assertThatThrownBy(allocator::allocate).isInstanceOf(TunnelOperationException.class).hasMessageContaining("No free");
        router.unreachable = true;
        assertThatThrownBy(allocator::allocate).isInstanceOf(TunnelOperationException.class).hasMessageContaining("router");
    }
}
