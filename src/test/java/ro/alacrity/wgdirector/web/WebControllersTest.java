package ro.alacrity.wgdirector.web;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oidcLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import ro.alacrity.wgdirector.address.AddressRejectedException;
import ro.alacrity.wgdirector.clientconfig.ClientConfigService;
import ro.alacrity.wgdirector.diagnostics.DiagnosticsService;
import ro.alacrity.wgdirector.domain.AppUserRepository;
import ro.alacrity.wgdirector.domain.AuditEventRepository;
import ro.alacrity.wgdirector.domain.AuditService;
import ro.alacrity.wgdirector.domain.DisabledReason;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.security.CurrentUser;
import ro.alacrity.wgdirector.security.CurrentUserProvider;
import ro.alacrity.wgdirector.tunnel.CreateTunnelRequest;
import ro.alacrity.wgdirector.tunnel.TunnelNotFoundException;
import ro.alacrity.wgdirector.tunnel.TunnelService;

@WebMvcTest(controllers = {TunnelController.class, AdminController.class, PageController.class},
        excludeAutoConfiguration = {
                org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration.class,
                org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration.class})
@Import({WebTestSecurityConfig.class, WebAdvice.class})
class WebControllersTest {

    @Autowired MockMvc mvc;
    @MockitoBean TunnelService tunnels;
    @MockitoBean CurrentUserProvider currentUserProvider;
    @MockitoBean ClientConfigService clientConfig;
    @MockitoBean DiagnosticsService diagnostics;
    @MockitoBean AuditEventRepository audit;
    @MockitoBean AuditService auditService;
    @MockitoBean AppUserRepository users;

    private final CurrentUser alice = new CurrentUser("sub-a", "alice", null, "Alice", Set.of("wgdirector-users"), true, false, false);

    @BeforeEach
    void setUp() {
        when(currentUserProvider.current()).thenReturn(Optional.of(alice));
        when(currentUserProvider.require()).thenReturn(alice);
    }

    private static Tunnel tunnel(long id, String hex, String name) {
        Tunnel t = new Tunnel();
        t.setId(id);
        t.setHexId(hex);
        t.setName(name);
        t.setOwnerUsername("alice");
        t.setOwnerSubject("sub-a");
        t.setRemoteCidr("10.1.2.0/24");
        t.setRouterAddress("10.1.2.1/24");
        t.setClientAddress("10.1.2.2/24");
        t.setListenPort(51820);
        t.setInterfaceName("wgdir-" + hex);
        t.setRouterPublicKey("routerpub");
        t.setClientPublicKey("clientpub");
        t.setEnabled(true);
        t.setCreatedAt(Instant.parse("2026-01-01T10:00:00Z"));
        return t;
    }

    @Test
    void listPageRendersEscapedTunnels() throws Exception {
        when(tunnels.listOwn(alice)).thenReturn(List.of(tunnel(1, "0A1B", "<b>home</b>")));
        mvc.perform(get("/").with(oidcLogin()))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("&lt;b&gt;home&lt;/b&gt;")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("0A1B")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("enabled")));
    }

    @Test
    void userWithoutGroupSeesExplanationAndNoLinks() throws Exception {
        CurrentUser bob = new CurrentUser("sub-b", "bob", null, "Bob", Set.of(), false, false, false);
        when(currentUserProvider.current()).thenReturn(Optional.of(bob));
        when(currentUserProvider.require()).thenReturn(bob);
        when(tunnels.listOwn(bob)).thenReturn(List.of(tunnel(2, "FFFF", "old")));
        mvc.perform(get("/").with(oidcLogin()))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("wgdirector-users")))
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("/tunnels/new"))));
        mvc.perform(get("/tunnels/new").with(oidcLogin())).andExpect(status().isForbidden());
    }

    @Test
    void createRedirectsToDetails() throws Exception {
        when(tunnels.create(any(), any())).thenReturn(tunnel(7, "00AA", "laptop"));
        mvc.perform(post("/tunnels").with(oidcLogin()).with(csrf())
                        .param("name", "laptop").param("remote", "10.1.2.0/24")
                        .param("usePresharedKey", "true").param("enabled", "true"))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("/tunnels/7"));
        verify(tunnels).create(any(), any(CreateTunnelRequest.class));
    }

    @Test
    void createWithRejectedAddressShowsMessage() throws Exception {
        when(tunnels.create(any(), any())).thenThrow(new AddressRejectedException("overlaps tunnel 1234"));
        mvc.perform(post("/tunnels").with(oidcLogin()).with(csrf())
                        .param("name", "laptop").param("remote", "10.1.2.0/24"))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("overlaps tunnel 1234")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("value=\"laptop\"")));
    }

    @Test
    void createWithInvalidNameShowsValidationError() throws Exception {
        mvc.perform(post("/tunnels").with(oidcLogin()).with(csrf()).param("name", "").param("remote", "10.1.2.0/24"))
                .andExpect(status().isUnprocessableEntity());
        verify(tunnels, never()).create(any(), any());
    }

    @Test
    void postWithoutCsrfIsRejected() throws Exception {
        mvc.perform(post("/tunnels").with(oidcLogin()).param("name", "x").param("remote", "10.1.2.0/24"))
                .andExpect(status().isForbidden());
    }

    @Test
    void otherUsersTunnelIsNotFound() throws Exception {
        when(tunnels.get(alice, 99L)).thenThrow(new TunnelNotFoundException(99));
        mvc.perform(get("/tunnels/99").with(oidcLogin())).andExpect(status().isNotFound());
    }

    @Test
    void detailsPageShowsKeysAndConfigSection() throws Exception {
        when(tunnels.get(alice, 1L)).thenReturn(tunnel(1, "0A1B", "home"));
        mvc.perform(get("/tunnels/1").with(oidcLogin()))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("wgdir-0a1b.conf")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("routerpub")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("vpn.example.org:51820")));
    }

    @Test
    void downloadHasSafeHeaders() throws Exception {
        Tunnel t = tunnel(1, "0A1B", "home");
        when(tunnels.get(alice, 1L)).thenReturn(t);
        when(clientConfig.wgQuick(t)).thenReturn("[Interface]\n");
        mvc.perform(get("/tunnels/1/config.conf").with(oidcLogin()))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Disposition", org.hamcrest.Matchers.containsString("attachment")))
                .andExpect(header().string("Content-Disposition", org.hamcrest.Matchers.containsString("wgdir-0a1b.conf")))
                .andExpect(header().string("Content-Type", "text/plain;charset=UTF-8"))
                .andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(content().string("[Interface]\n"));
    }

    @Test
    void qrIsNotCached() throws Exception {
        Tunnel t = tunnel(1, "0A1B", "home");
        when(tunnels.get(alice, 1L)).thenReturn(t);
        when(clientConfig.qrPng(t)).thenReturn(new byte[] {1, 2, 3});
        mvc.perform(get("/tunnels/1/qr.png").with(oidcLogin()))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", "image/png"))
                .andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")));
    }

    @Test
    void adminPageForbiddenForNonAdmin() throws Exception {
        mvc.perform(get("/admin").with(oidcLogin())).andExpect(status().isForbidden());
    }

    @Test
    void adminPageRendersForAdmin() throws Exception {
        CurrentUser admin = new CurrentUser("sub-x", "root", null, "Root", Set.of(), true, true, false);
        when(currentUserProvider.current()).thenReturn(Optional.of(admin));
        when(currentUserProvider.require()).thenReturn(admin);
        when(tunnels.listAll(admin)).thenReturn(List.of(tunnel(1, "0A1B", "home")));
        when(users.findAll()).thenReturn(List.of());
        when(audit.findTop200ByOrderByAtDesc()).thenReturn(List.of());
        mvc.perform(get("/admin").param("owner", "ali").with(oidcLogin()))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("0A1B")));
    }

    @Test
    void deleteWithoutConfirmationIsRejected() throws Exception {
        mvc.perform(post("/tunnels/1/delete").with(oidcLogin()).with(csrf()))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("/tunnels/1"));
        verify(tunnels, never()).delete(any(), anyLong());
    }

    @Test
    void deleteWithConfirmationDeletes() throws Exception {
        mvc.perform(post("/tunnels/1/delete").with(oidcLogin()).with(csrf()).param("confirm", "true"))
                .andExpect(redirectedUrl("/"));
        verify(tunnels).delete(alice, 1L);
    }

    @Test
    void approveForbiddenForNonAdmin() throws Exception {
        mvc.perform(post("/admin/tunnels/1/approve").with(oidcLogin()).with(csrf())).andExpect(status().isForbidden());
        verify(tunnels, never()).approve(any(), anyLong());
    }

    @Test
    void approveAsAdminCallsServiceAndRedirectsOnlyToAllowedTargets() throws Exception {
        CurrentUser admin = new CurrentUser("sub-x", "root", null, "Root", Set.of(), true, true, false);
        when(currentUserProvider.current()).thenReturn(Optional.of(admin));
        when(currentUserProvider.require()).thenReturn(admin);
        mvc.perform(post("/admin/tunnels/5/approve").with(oidcLogin()).with(csrf())
                        .header("Referer", "http://localhost/tunnels/5"))
                .andExpect(redirectedUrl("/tunnels/5"));
        mvc.perform(post("/admin/tunnels/5/approve").with(oidcLogin()).with(csrf())
                        .header("Referer", "http://evil.example/steal"))
                .andExpect(redirectedUrl("/admin"));
        verify(tunnels, org.mockito.Mockito.times(2)).approve(admin, 5L);
    }

    @Test
    void pendingBadgeRendersAndOwnerHasNoEnableButton() throws Exception {
        Tunnel t = tunnel(3, "0C0C", "wait");
        t.setApproved(false);
        t.setEnabled(false);
        when(tunnels.get(alice, 3L)).thenReturn(t);
        mvc.perform(get("/tunnels/3").with(oidcLogin()))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("Pending approval")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("Waiting for an administrator")))
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("/enable"))))
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("/approve"))));
    }

    private CurrentUser asAdmin() {
        CurrentUser admin = new CurrentUser("sub-x", "root", null, "Root", Set.of(), true, true, false);
        when(currentUserProvider.current()).thenReturn(Optional.of(admin));
        when(currentUserProvider.require()).thenReturn(admin);
        return admin;
    }

    @Test
    void adminCannotDownloadOthersConfig() throws Exception {
        CurrentUser admin = asAdmin();
        Tunnel t = tunnel(1, "0A1B", "home");
        when(tunnels.get(admin, 1L)).thenReturn(t);
        mvc.perform(get("/tunnels/1/config.conf").with(oidcLogin())).andExpect(status().isForbidden());
        mvc.perform(get("/tunnels/1/qr.png").with(oidcLogin())).andExpect(status().isForbidden());
        verify(clientConfig, never()).wgQuick(any());
        verify(auditService, never()).record(any(), any(), any(), any());
    }

    @Test
    void adminDetailsShowsNoteInsteadOfDownloads() throws Exception {
        CurrentUser admin = asAdmin();
        when(tunnels.get(admin, 1L)).thenReturn(tunnel(1, "0A1B", "home"));
        mvc.perform(get("/tunnels/1").with(oidcLogin()))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("Only the owner can download")))
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("config.conf"))));
    }

    @Test
    void downloadIsAudited() throws Exception {
        Tunnel t = tunnel(1, "0A1B", "home");
        when(tunnels.get(alice, 1L)).thenReturn(t);
        when(clientConfig.wgQuick(t)).thenReturn("x");
        mvc.perform(get("/tunnels/1/config.conf").with(oidcLogin())).andExpect(status().isOk());
        verify(auditService).record("alice", "CONFIG_DOWNLOADED", "0A1B", "format=wg-quick");
    }

    @Test
    void qrOnlyShownOnRequest() throws Exception {
        when(tunnels.get(alice, 1L)).thenReturn(tunnel(1, "0A1B", "home"));
        mvc.perform(get("/tunnels/1").with(oidcLogin()))
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("qr.png"))))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("Show QR code")));
        mvc.perform(get("/tunnels/1").param("qr", "1").with(oidcLogin()))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("qr.png")));
    }

    @Test
    void lastErrorHiddenFromOwnerVisibleToAdmin() throws Exception {
        Tunnel t = tunnel(1, "0A1B", "home");
        t.setLastError("secret router detail 10.9.9.9");
        when(tunnels.get(alice, 1L)).thenReturn(t);
        mvc.perform(get("/tunnels/1").with(oidcLogin()))
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("secret router detail"))))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("an administrator can see the details")));
        CurrentUser admin = asAdmin();
        when(tunnels.get(admin, 1L)).thenReturn(t);
        mvc.perform(get("/tunnels/1").with(oidcLogin()))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("secret router detail")));
    }

    @Test
    void diagnosticsFailureIsGeneric() throws Exception {
        Tunnel t = tunnel(1, "0A1B", "home");
        when(tunnels.get(alice, 1L)).thenReturn(t);
        when(diagnostics.run(t)).thenThrow(new RuntimeException("boom 10.9.9.9"));
        mvc.perform(post("/tunnels/1/diagnostics").with(oidcLogin()).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("boom"))));
    }

    @Test
    void ownerCannotEnableAdminDisabledTunnel() throws Exception {
        Tunnel t = tunnel(1, "0A1B", "home");
        t.setEnabled(false);
        t.setDisabledReason(DisabledReason.ADMIN);
        when(tunnels.get(alice, 1L)).thenReturn(t);
        mvc.perform(get("/tunnels/1").with(oidcLogin()))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("Disabled by an administrator")))
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("/enable"))));
    }

    @Test
    void adminTableHasNoEnableForUnapprovedTunnel() throws Exception {
        CurrentUser admin = asAdmin();
        Tunnel t = tunnel(1, "0A1B", "home");
        t.setApproved(false);
        t.setEnabled(false);
        when(tunnels.listAll(admin)).thenReturn(List.of(t));
        when(users.findAll()).thenReturn(List.of());
        when(audit.findTop200ByOrderByAtDesc()).thenReturn(List.of());
        mvc.perform(get("/admin").with(oidcLogin()))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("/enable"))))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("/approve")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("sub-a")));
    }
}
