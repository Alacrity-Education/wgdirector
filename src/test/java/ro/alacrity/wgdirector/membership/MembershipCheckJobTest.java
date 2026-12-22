package ro.alacrity.wgdirector.membership;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.domain.AppUser;
import ro.alacrity.wgdirector.domain.AppUserRepository;
import ro.alacrity.wgdirector.domain.AuditService;
import ro.alacrity.wgdirector.domain.DisabledReason;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.domain.TunnelRepository;
import ro.alacrity.wgdirector.tunnel.TunnelService;

class MembershipCheckJobTest {

    private MembershipSource source;
    private AppUserRepository users;
    private TunnelRepository tunnels;
    private TunnelService tunnelService;
    private AuditService audit;
    private MembershipCheckJob job;
    private AppUser alice;

    @BeforeEach
    void setUp() {
        source = mock(MembershipSource.class);
        users = mock(AppUserRepository.class);
        tunnels = mock(TunnelRepository.class);
        tunnelService = mock(TunnelService.class);
        audit = mock(AuditService.class);
        WgDirectorProperties props = new WgDirectorProperties(
                new WgDirectorProperties.Security("groups", java.util.List.of("users"), java.util.List.of("admins"), "authentik", 10, java.util.List.of("requesters"), 2, java.time.Duration.ofHours(8)),
                null, null, null,
                new WgDirectorProperties.Membership(null, "oidc-refresh", null, true, java.time.Duration.ofHours(2)), null);
        job = new MembershipCheckJob(source, users, tunnels, tunnelService, audit, props);
        alice = new AppUser();
        alice.setSubject("alice");
        alice.setUsername("alice");
        when(users.findAll()).thenReturn(List.of(alice));
        Tunnel t1 = tunnel(1L, "0A1B");
        Tunnel t2 = tunnel(2L, "0A1C");
        when(tunnels.findByOwnerSubjectAndEnabledTrue("alice")).thenReturn(List.of(t1, t2));
    }

    private static Tunnel tunnel(long id, String hex) {
        return tunnel(id, hex, "alice");
    }

    private static Tunnel tunnel(long id, String hex, String owner) {
        Tunnel t = mock(Tunnel.class);
        when(t.getOwnerSubject()).thenReturn(owner);
        when(t.getId()).thenReturn(id);
        when(t.getHexId()).thenReturn(hex);
        return t;
    }

    @Test
    void lostGroupDisablesAllEnabledTunnels() {
        when(source.currentGroups(alice)).thenReturn(Optional.of(Set.of("other")));
        MembershipCheckJob.Summary s = job.runCheck();
        verify(tunnelService).disableBySystem(eq(1L), eq(DisabledReason.PERMISSION_REVOKED), anyString());
        verify(tunnelService).disableBySystem(eq(2L), eq(DisabledReason.PERMISSION_REVOKED), anyString());
        // the PERMISSION_REVOKED audit event is recorded once, by TunnelService.disableBySystem (mocked here)
        verify(audit, org.mockito.Mockito.never()).record(anyString(), eq("PERMISSION_REVOKED"), anyString(), anyString());
        assertThat(s).isEqualTo(new MembershipCheckJob.Summary(1, 2, 0, 0));
        assertThat(alice.isMayCreate()).isFalse();
    }

    @Test
    void unknownUserDisables() {
        when(source.currentGroups(alice)).thenReturn(Optional.empty());
        job.runCheck();
        verify(tunnelService).disableBySystem(eq(1L), eq(DisabledReason.PERMISSION_REVOKED), anyString());
    }

    @Test
    void lookupFailureWithinStalenessWindowChangesNothing() {
        alice.setMayCreate(true);
        alice.setLastMembershipCheckAt(java.time.Instant.now().minusSeconds(600));
        when(source.currentGroups(alice)).thenThrow(new MembershipLookupException("down", null));
        MembershipCheckJob.Summary s = job.runCheck();
        verify(tunnelService, never()).disableBySystem(anyLong(), any(), any());
        assertThat(s.errors()).isEqualTo(1);
    }

    @Test
    void stillPermittedKeepsTunnelsAndUpdatesFlags() {
        when(source.currentGroups(alice)).thenReturn(Optional.of(Set.of("users", "admins")));
        job.runCheck();
        verify(tunnelService, never()).disableBySystem(anyLong(), any(), any());
        assertThat(alice.isMayCreate()).isTrue();
        assertThat(alice.isAdmin()).isTrue();
        assertThat(alice.getLastMembershipCheckAt()).isNotNull();
    }

    @Test
    void lookupFailureWithoutRecentSuccessFailsClosed() {
        alice.setMayCreate(true);
        alice.setAdmin(true);
        alice.setLastMembershipCheckAt(java.time.Instant.now().minus(java.time.Duration.ofHours(3)));
        when(source.currentGroups(alice)).thenThrow(new MembershipLookupException("down", null));
        MembershipCheckJob.Summary s = job.runCheck();
        verify(tunnelService).disableBySystem(eq(1L), eq(DisabledReason.PERMISSION_REVOKED), org.mockito.ArgumentMatchers.contains("could not be verified"));
        verify(tunnelService).disableBySystem(eq(2L), eq(DisabledReason.PERMISSION_REVOKED), anyString());
        assertThat(alice.isMayCreate()).isFalse();
        assertThat(alice.isAdmin()).isFalse();
        assertThat(s.errors()).isEqualTo(1);
    }

    @Test
    void neverVerifiedAndFailingFailsClosed() {
        when(source.currentGroups(alice)).thenThrow(new MembershipLookupException("down", null));
        job.runCheck();
        verify(tunnelService).disableBySystem(eq(1L), eq(DisabledReason.PERMISSION_REVOKED), anyString());
        assertThat(alice.getLastMembershipCheckAt()).isNull();
    }

    @Test
    void usersWithoutTunnelsAreRefreshedToo() {
        AppUser bob = new AppUser();
        bob.setSubject("bob");
        bob.setUsername("bob");
        bob.setMayCreate(true);
        bob.setAdmin(true);
        when(users.findAll()).thenReturn(List.of(bob));
        when(tunnels.findByOwnerSubjectAndEnabledTrue("bob")).thenReturn(List.of());
        when(source.currentGroups(bob)).thenReturn(Optional.of(Set.of("requesters")));
        MembershipCheckJob.Summary s = job.runCheck();
        assertThat(s.checked()).isEqualTo(1);
        assertThat(bob.isAdmin()).isFalse();
        assertThat(bob.isMayCreate()).isTrue();
        assertThat(bob.isRequiresApproval()).isTrue();
        assertThat(bob.getLastMembershipCheckAt()).isNotNull();
        verify(users).save(bob);
        verify(tunnelService, never()).disableBySystem(anyLong(), any(), any());
    }

    @Test
    void orphanOwnerTunnelsAreDisabled() {
        when(source.currentGroups(alice)).thenReturn(Optional.of(Set.of("users")));
        List<Tunnel> enabledAll = List.of(tunnel(7L, "0A77", "ghost"), tunnel(8L, "0A78", "alice"));
        when(tunnels.findByEnabledTrue()).thenReturn(enabledAll);
        MembershipCheckJob.Summary s = job.runCheck();
        verify(tunnelService).disableBySystem(eq(7L), eq(DisabledReason.PERMISSION_REVOKED), org.mockito.ArgumentMatchers.contains("unknown owner"));
        verify(tunnelService, never()).disableBySystem(eq(8L), any(), any());
        assertThat(s.revoked()).isEqualTo(1);
    }

    @Test
    void retriesPendingCleanups() {
        when(source.currentGroups(alice)).thenReturn(Optional.of(Set.of("users")));
        when(tunnelService.retryPendingCleanups()).thenReturn(3);
        assertThat(job.runCheck().cleanupsRetried()).isEqualTo(3);
        verify(tunnelService).retryPendingCleanups();
    }

    @Test
    void cleanupRetryFailureDoesNotAbortRun() {
        when(source.currentGroups(alice)).thenReturn(Optional.of(Set.of("users")));
        when(tunnelService.retryPendingCleanups()).thenThrow(new RuntimeException("boom"));
        assertThat(job.runCheck().checked()).isEqualTo(1);
    }
}
