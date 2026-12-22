package ro.alacrity.wgdirector.tunnel;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.access.AccessDeniedException;

import ro.alacrity.wgdirector.address.AddressPlan;
import ro.alacrity.wgdirector.address.AddressPolicy;
import ro.alacrity.wgdirector.address.AddressRejectedException;
import ro.alacrity.wgdirector.domain.AuditService;
import ro.alacrity.wgdirector.domain.DisabledReason;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.domain.TunnelRepository;
import ro.alacrity.wgdirector.security.CurrentUser;

class DefaultTunnelServiceTest {
    TunnelRepository repo = mock(TunnelRepository.class);
    AddressPolicy policy = mock(AddressPolicy.class);
    RouterProvisioner provisioner = mock(RouterProvisioner.class);
    AuditService audit = mock(AuditService.class);
    HexIdAllocator hex = mock(HexIdAllocator.class);
    ListenPortAllocator ports = mock(ListenPortAllocator.class);
    DefaultTunnelService service;

    CurrentUser alice = new CurrentUser("alice-sub", "alice", null, "Alice", Set.of(), true, false, false);
    CurrentUser bob = new CurrentUser("bob-sub", "bob", null, "Bob", Set.of(), true, false, false);
    CurrentUser admin = new CurrentUser("adm-sub", "adm", null, "Adm", Set.of(), true, true, false);
    CurrentUser revokedAlice = new CurrentUser("alice-sub", "alice", null, "Alice", Set.of(), false, false, false);

    @BeforeEach
    void setUp() {
        service = new DefaultTunnelService(repo, policy, provisioner, audit, hex, ports, TestSupport.props(2, 51820, 51830));
        when(repo.save(any(Tunnel.class))).thenAnswer(i -> i.getArgument(0));
        when(repo.saveAndFlush(any(Tunnel.class))).thenAnswer(i -> {
            Tunnel t = i.getArgument(0);
            t.setId(7L);
            return t;
        });
        when(hex.allocate()).thenReturn("0A1B");
        when(ports.allocate()).thenReturn(51820);
        when(policy.validateAndPlan(any(), any(), anyBoolean()))
                .thenReturn(new AddressPlan("10.20.30.0/24", "10.20.30.1/24", null, "10.20.30.2/24"));
    }

    private Tunnel stored(long id, String owner, boolean enabled, DisabledReason reason) {
        Tunnel t = TestSupport.tunnel(id, "00A" + id, owner);
        t.setEnabled(enabled);
        t.setDisabledReason(reason);
        when(repo.findById(id)).thenReturn(Optional.of(t));
        return t;
    }

    @Test
    void createGeneratesEverythingAndProvisions() {
        var t = service.create(alice, new CreateTunnelRequest("home", "10.20.30.0/24", null, true, true));
        assertThat(t.getHexId()).isEqualTo("0A1B");
        assertThat(t.getInterfaceName()).isEqualTo("wgdir-0A1B");
        assertThat(t.getClientPrivateKey()).isNotNull();
        assertThat(t.getPresharedKey()).isNotNull();
        assertThat(t.isEnabled()).isTrue();
        assertThat(t.getLastProvisionedAt()).isNotNull();
        verify(provisioner).provision(t);
        verify(audit).record("alice", "TUNNEL_CREATED", "0A1B", "name=home remote=10.20.30.0/24 enabled=true");
        verify(audit).record("alice", "TUNNEL_ENABLED", "0A1B", null);
    }

    @Test
    void createWithOwnPublicKeyStoresNoClientPrivateKey() {
        String pub = WireGuardKeys.generateKeyPair().publicKey();
        var t = service.create(alice, new CreateTunnelRequest("home", "10.20.30.0/24", pub, false, false));
        assertThat(t.getClientPrivateKey()).isNull();
        assertThat(t.getClientPublicKey()).isEqualTo(pub);
        assertThat(t.isEnabled()).isFalse();
        verify(provisioner, never()).provision(any());
    }

    @Test
    void createRejectsInvalidPublicKeyAndNoPermissionAndQuota() {
        assertThatThrownBy(() -> service.create(alice, new CreateTunnelRequest("x", "10.20.30.0/24", "bogus", false, false)))
                .isInstanceOf(TunnelOperationException.class);
        assertThatThrownBy(() -> service.create(revokedAlice, new CreateTunnelRequest("x", "10.20.30.0/24", null, false, false)))
                .isInstanceOf(AccessDeniedException.class);
        when(repo.countByOwnerSubject("alice-sub")).thenReturn(2L);
        assertThatThrownBy(() -> service.create(alice, new CreateTunnelRequest("x", "10.20.30.0/24", null, false, false)))
                .isInstanceOf(TunnelOperationException.class).hasMessageContaining("limit");
        when(repo.countByOwnerSubject("adm-sub")).thenReturn(50L);
        assertThat(service.create(admin, new CreateTunnelRequest("x", "10.20.30.0/24", null, false, false))).isNotNull();
    }

    @Test
    void blankNetworkWithoutAutoAllocationIsRejected() {
        assertThatThrownBy(() -> service.create(alice, new CreateTunnelRequest("x", " ", null, false, false)))
                .isInstanceOf(AddressRejectedException.class).hasMessageContaining("Enter a remote network");
    }

    @Test
    void autoAllocationAssignsBlankRequestsAndOnlyAdminsMayNameANetwork() {
        when(policy.autoAllocates()).thenReturn(true);
        when(policy.allocate()).thenReturn(new AddressPlan("10.12.31.4/30", "10.12.31.5/30", null, "10.12.31.6/30"));
        var t = service.create(alice, new CreateTunnelRequest("auto", "", null, false, false));
        assertThat(t.getRemoteCidr()).isEqualTo("10.12.31.4/30");
        assertThat(t.getClientAddress()).isEqualTo("10.12.31.6/30");
        assertThatThrownBy(() -> service.create(alice, new CreateTunnelRequest("x", "10.20.30.0/24", null, false, false)))
                .isInstanceOf(AddressRejectedException.class).hasMessageContaining("assigned automatically");
        assertThat(service.create(admin, new CreateTunnelRequest("x", "10.20.30.0/24", null, false, false))
                .getRemoteCidr()).isEqualTo("10.20.30.0/24");
    }

    @Test
    void addressRejectionPropagates() {
        when(policy.validateAndPlan(any(), any(), anyBoolean())).thenThrow(new AddressRejectedException("nope"));
        assertThatThrownBy(() -> service.create(alice, new CreateTunnelRequest("x", "8.8.8.0/24", null, false, true)))
                .isInstanceOf(AddressRejectedException.class);
    }

    @Test
    void provisionFailureOnCreateKeepsTunnelDisabledWithError() {
        doThrow(new TunnelOperationException("Router error: boom")).when(provisioner).provision(any());
        assertThatThrownBy(() -> service.create(alice, new CreateTunnelRequest("x", "10.20.30.0/24", null, false, true)))
                .isInstanceOf(TunnelOperationException.class)
                .hasMessageContaining("WGDIR 0A1B").hasMessageNotContaining("boom");
        verify(repo).save(any(Tunnel.class));
    }

    @Test
    void otherUsersTunnelIsNotFoundButAdminSeesIt() {
        stored(5, "bob-sub", false, null);
        assertThatThrownBy(() -> service.get(alice, 5)).isInstanceOf(TunnelNotFoundException.class);
        assertThatThrownBy(() -> service.disable(alice, 5)).isInstanceOf(TunnelNotFoundException.class);
        assertThatThrownBy(() -> service.delete(alice, 5)).isInstanceOf(TunnelNotFoundException.class);
        assertThat(service.get(admin, 5)).isNotNull();
        assertThatThrownBy(() -> service.get(alice, 99)).isInstanceOf(TunnelNotFoundException.class);
    }

    @Test
    void listAllAndPinAreAdminOnly() {
        stored(5, "alice-sub", false, null);
        assertThatThrownBy(() -> service.listAll(alice)).isInstanceOf(AccessDeniedException.class);
        assertThatThrownBy(() -> service.setPinned(alice, 5, true)).isInstanceOf(AccessDeniedException.class);
        assertThat(service.setPinned(admin, 5, true).isPinned()).isTrue();
        verify(audit).record("adm", "TUNNEL_PINNED", "00A5", null);
    }

    @Test
    void enableRequiresMayCreate() {
        stored(5, "alice-sub", false, DisabledReason.PERMISSION_REVOKED);
        assertThatThrownBy(() -> service.enable(revokedAlice, 5)).isInstanceOf(AccessDeniedException.class);
        verify(provisioner, never()).provision(any());
        stored(6, "alice-sub", false, DisabledReason.USER);
        Tunnel t = service.enable(alice, 6);
        assertThat(t.isEnabled()).isTrue();
        assertThat(t.getDisabledReason()).isNull();
    }

    @Test
    void ownerCannotReEnableAdminDisabledOrRevokedTunnel() {
        stored(5, "alice-sub", false, DisabledReason.ADMIN);
        stored(6, "alice-sub", false, DisabledReason.PERMISSION_REVOKED);
        assertThatThrownBy(() -> service.enable(alice, 5)).isInstanceOf(AccessDeniedException.class)
                .hasMessageContaining("administrator");
        assertThatThrownBy(() -> service.enable(alice, 6)).isInstanceOf(AccessDeniedException.class);
        verify(provisioner, never()).provision(any());
        assertThat(service.enable(admin, 5).isEnabled()).isTrue();
    }

    @Test
    void adminCannotEnableUnapprovedTunnelViaEnable() {
        Tunnel t = stored(5, "carol-sub", false, DisabledReason.PENDING_APPROVAL);
        t.setApproved(false);
        assertThatThrownBy(() -> service.enable(admin, 5)).isInstanceOf(TunnelOperationException.class)
                .hasMessageContaining("approval");
        verify(provisioner, never()).provision(any());
    }

    @Test
    void adminMayEnableRevokedTunnelOfOthers() {
        stored(5, "alice-sub", false, DisabledReason.PERMISSION_REVOKED);
        assertThat(service.enable(admin, 5).isEnabled()).isTrue();
    }

    @Test
    void enableFailureKeepsDisabledAndSetsError() {
        Tunnel t = stored(5, "alice-sub", false, DisabledReason.USER);
        doThrow(new TunnelOperationException("Router error: down")).when(provisioner).provision(t);
        assertThatThrownBy(() -> service.enable(alice, 5)).isInstanceOf(TunnelOperationException.class);
        assertThat(t.isEnabled()).isFalse();
        assertThat(t.getLastError()).contains("down");
    }

    @Test
    void routerErrorsAreGenericForUsersButDetailedInLastError() {
        Tunnel t = stored(5, "alice-sub", false, DisabledReason.USER);
        doThrow(new RouterOperationException("WGDIR 00A5", "Router error: secret internal 10.9.8.7", null))
                .when(provisioner).provision(t);
        assertThatThrownBy(() -> service.enable(alice, 5)).isInstanceOf(TunnelOperationException.class)
                .hasMessageContaining("WGDIR 00A5").hasMessageNotContaining("secret").hasMessageNotContaining("10.9.8.7");
        assertThat(t.getLastError()).contains("secret internal");
        // a raw exception from the provisioner is wrapped, not leaked
        doThrow(new IllegalStateException("socket reset by 1.2.3.4")).when(provisioner).provision(t);
        assertThatThrownBy(() -> service.enable(alice, 5)).hasMessageNotContaining("1.2.3.4");
    }

    @Test
    void disableSetsReasonByActor() {
        stored(5, "alice-sub", true, null);
        assertThat(service.disable(alice, 5).getDisabledReason()).isEqualTo(DisabledReason.USER);
        stored(6, "alice-sub", true, null);
        assertThat(service.disable(admin, 6).getDisabledReason()).isEqualTo(DisabledReason.ADMIN);
        verify(audit).record(eq("adm"), eq("TUNNEL_DISABLED"), any(), any());
    }

    @Test
    void disableFailureKeepsEnabled() {
        Tunnel t = stored(5, "alice-sub", true, null);
        doThrow(new TunnelOperationException("Router error: down")).when(provisioner).deprovision(t);
        assertThatThrownBy(() -> service.disable(alice, 5)).isInstanceOf(TunnelOperationException.class);
        assertThat(t.isEnabled()).isTrue();
        assertThat(t.getLastError()).contains("down");
    }

    @Test
    void deleteAlwaysRemovesRouterEntriesEvenForDisabledTunnels() {
        Tunnel on = stored(5, "alice-sub", true, null);
        service.delete(alice, 5);
        verify(provisioner).deprovision(on);
        verify(repo).delete(on);
        Tunnel off = stored(6, "alice-sub", false, DisabledReason.USER);
        service.delete(alice, 6);
        verify(provisioner).deprovision(off);
        verify(repo).delete(off);
    }

    @Test
    void deleteFailureKeepsRowAndMarksCleanupPending() {
        Tunnel t = stored(5, "alice-sub", true, null);
        doThrow(new TunnelOperationException("Router error: down")).when(provisioner).deprovision(t);
        assertThatThrownBy(() -> service.delete(alice, 5)).isInstanceOf(TunnelOperationException.class)
                .hasMessageNotContaining("down");
        verify(repo, never()).delete(any(Tunnel.class));
        assertThat(t.isEnabled()).isFalse();
        assertThat(t.isRouterCleanupPending()).isTrue();
        verify(repo).save(t);
    }

    @Test
    void retryPendingCleanupsCleansOnlyDisabledPendingTunnels() {
        Tunnel ok = stored(5, "alice-sub", false, DisabledReason.USER);
        ok.setRouterCleanupPending(true);
        ok.setLastError("old");
        Tunnel failing = stored(6, "alice-sub", false, DisabledReason.USER);
        failing.setRouterCleanupPending(true);
        Tunnel stale = stored(7, "alice-sub", true, null);
        stale.setRouterCleanupPending(true);
        when(repo.findByRouterCleanupPendingTrue()).thenReturn(java.util.List.of(ok, failing, stale));
        doThrow(new TunnelOperationException("down")).when(provisioner).deprovision(failing);
        assertThat(service.retryPendingCleanups()).isEqualTo(1);
        assertThat(ok.isRouterCleanupPending()).isFalse();
        assertThat(ok.getLastError()).isNull();
        assertThat(failing.isRouterCleanupPending()).isTrue();
        verify(provisioner, never()).deprovision(stale);
    }

    @Test
    void disableBySystemDisablesEvenWhenRouterFails() {
        Tunnel t = stored(5, "alice-sub", true, null);
        doThrow(new TunnelOperationException("Router error: down")).when(provisioner).deprovision(t);
        service.disableBySystem(5, DisabledReason.PERMISSION_REVOKED, "group removed");
        assertThat(t.isEnabled()).isFalse();
        assertThat(t.getDisabledReason()).isEqualTo(DisabledReason.PERMISSION_REVOKED);
        assertThat(t.getLastError()).contains("down");
        assertThat(t.isRouterCleanupPending()).isTrue();
        verify(repo).save(t);
        verify(audit).record(eq("system"), eq("PERMISSION_REVOKED"), eq("00A5"), any());
    }

    // ---- approval workflow ----

    CurrentUser carol = new CurrentUser("carol-sub", "carol", null, "Carol", Set.of("requesters"), true, false, true);

    @Test
    void requesterTunnelIsCreatedPendingAndNeverProvisioned() {
        var t = service.create(carol, new CreateTunnelRequest("lab", "10.20.30.0/24", null, true, true));
        assertThat(t.isApproved()).isFalse();
        assertThat(t.isEnabled()).isFalse();
        assertThat(t.getDisabledReason()).isEqualTo(DisabledReason.PENDING_APPROVAL);
        assertThat(t.getApprovedBy()).isNull();
        verify(provisioner, never()).provision(any());
    }

    @Test
    void normalUserTunnelIsApprovedImplicitly() {
        var t = service.create(alice, new CreateTunnelRequest("home", "10.20.30.0/24", null, false, false));
        assertThat(t.isApproved()).isTrue();
        assertThat(t.getApprovedBy()).isEqualTo("alice");
    }

    @Test
    void ownerCannotEnableUnapprovedTunnel() {
        Tunnel t = stored(5, "carol-sub", false, DisabledReason.PENDING_APPROVAL);
        t.setApproved(false);
        assertThatThrownBy(() -> service.enable(carol, 5)).isInstanceOf(TunnelOperationException.class)
                .hasMessageContaining("approval");
        verify(provisioner, never()).provision(any());
    }

    @Test
    void approvalStandsWhenProvisioningFails() {
        Tunnel t = stored(5, "carol-sub", false, DisabledReason.PENDING_APPROVAL);
        t.setApproved(false);
        doThrow(new RouterOperationException("WGDIR 00A5", "Router error: down", null)).when(provisioner).provision(t);
        assertThatThrownBy(() -> service.approve(admin, 5)).isInstanceOf(TunnelOperationException.class)
                .hasMessageNotContaining("down");
        assertThat(t.isApproved()).isTrue();
        assertThat(t.getApprovedBy()).isEqualTo("adm");
        assertThat(t.isEnabled()).isFalse();
        assertThat(t.getLastError()).contains("down");
        verify(audit).record("adm", "TUNNEL_APPROVED", t.getHexId(), "owner=carol-sub");
    }

    @Test
    void pendingQuotaAppliesToRequestersOnly() {
        when(repo.countByOwnerSubjectAndApprovedFalse("carol-sub")).thenReturn(2L);
        assertThatThrownBy(() -> service.create(carol, new CreateTunnelRequest("x", "10.20.30.0/24", null, false, false)))
                .isInstanceOf(TunnelOperationException.class).hasMessageContaining("awaiting approval");
        verify(repo, never()).saveAndFlush(any());
        when(repo.countByOwnerSubjectAndApprovedFalse("alice-sub")).thenReturn(9L);
        assertThat(service.create(alice, new CreateTunnelRequest("x", "10.20.30.0/24", null, false, false))).isNotNull();
    }

    @Test
    void createIsSerializedAcrossThreads() throws Exception {
        java.util.concurrent.atomic.AtomicInteger inside = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicInteger maxInside = new java.util.concurrent.atomic.AtomicInteger();
        when(policy.validateAndPlan(any(), any(), anyBoolean())).thenAnswer(i -> {
            maxInside.accumulateAndGet(inside.incrementAndGet(), Math::max);
            Thread.sleep(20);
            inside.decrementAndGet();
            return new AddressPlan("10.20.30.0/24", "10.20.30.1/24", null, "10.20.30.2/24");
        });
        var pool = java.util.concurrent.Executors.newFixedThreadPool(6);
        try {
            var futures = new java.util.ArrayList<java.util.concurrent.Future<?>>();
            for (int i = 0; i < 6; i++) {
                futures.add(pool.submit(() -> service.create(admin, new CreateTunnelRequest("x", "10.20.30.0/24", null, false, false))));
            }
            for (var f : futures) {
                f.get();
            }
        } finally {
            pool.shutdownNow();
        }
        assertThat(maxInside.get()).isEqualTo(1);
    }

    @Test
    void onlyAdminCanApprove() {
        Tunnel t = stored(5, "carol-sub", false, DisabledReason.PENDING_APPROVAL);
        t.setApproved(false);
        assertThatThrownBy(() -> service.approve(carol, 5)).isInstanceOf(AccessDeniedException.class);
        assertThatThrownBy(() -> service.approve(alice, 5)).isInstanceOf(AccessDeniedException.class);
        verify(provisioner, never()).provision(any());
    }

    @Test
    void adminApprovalEnablesAndOwnerCanToggleAfterwards() {
        Tunnel t = stored(5, "carol-sub", false, DisabledReason.PENDING_APPROVAL);
        t.setApproved(false);
        Tunnel approved = service.approve(admin, 5);
        assertThat(approved.isApproved()).isTrue();
        assertThat(approved.isEnabled()).isTrue();
        assertThat(approved.getApprovedBy()).isEqualTo("adm");
        assertThat(approved.getDisabledReason()).isNull();
        verify(provisioner).provision(t);
        verify(audit).record("adm", "TUNNEL_APPROVED", t.getHexId(), "owner=" + t.getOwnerUsername());

        service.disable(carol, 5);
        assertThat(t.isEnabled()).isFalse();
        service.enable(carol, 5);
        assertThat(t.isEnabled()).isTrue();
        assertThatThrownBy(() -> service.approve(admin, 5)).isInstanceOf(TunnelOperationException.class);
    }
}
