package ro.alacrity.wgdirector.web;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;

import org.springframework.http.CacheControl;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validator;
import ro.alacrity.wgdirector.address.AddressRejectedException;
import ro.alacrity.wgdirector.clientconfig.ClientConfigService;
import ro.alacrity.wgdirector.config.WgDirectorProperties;
import ro.alacrity.wgdirector.diagnostics.DiagnosticsResult;
import ro.alacrity.wgdirector.diagnostics.DiagnosticsService;
import ro.alacrity.wgdirector.domain.AuditEventRepository;
import ro.alacrity.wgdirector.domain.AuditService;
import ro.alacrity.wgdirector.domain.DisabledReason;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.security.CurrentUser;
import ro.alacrity.wgdirector.security.CurrentUserProvider;
import ro.alacrity.wgdirector.tunnel.CreateTunnelRequest;
import ro.alacrity.wgdirector.tunnel.TunnelOperationException;
import ro.alacrity.wgdirector.tunnel.TunnelService;

/** User-facing pages: tunnel list, creation, details, actions and config downloads. */
@Controller
public class TunnelController {

    private final TunnelService tunnels;
    private final CurrentUserProvider currentUserProvider;
    private final ClientConfigService clientConfig;
    private final DiagnosticsService diagnostics;
    private final AuditEventRepository audit;
    private final AuditService auditService;
    private final WgDirectorProperties props;
    private final Validator validator;

    public TunnelController(TunnelService tunnels, CurrentUserProvider currentUserProvider,
                            ClientConfigService clientConfig, DiagnosticsService diagnostics,
                            AuditEventRepository audit, AuditService auditService,
                            WgDirectorProperties props, Validator validator) {
        this.tunnels = tunnels;
        this.currentUserProvider = currentUserProvider;
        this.clientConfig = clientConfig;
        this.diagnostics = diagnostics;
        this.audit = audit;
        this.auditService = auditService;
        this.props = props;
        this.validator = validator;
    }

    @GetMapping("/")
    public String list(Model model) {
        CurrentUser user = currentUserProvider.require();
        model.addAttribute("tunnels", tunnels.listOwn(user));
        model.addAttribute("userGroups", props.security().userGroups());
        return "tunnels/list";
    }

    @GetMapping("/tunnels/new")
    public String newForm(Model model) {
        requireMayCreate();
        model.addAttribute("form", TunnelForm.defaults());
        addFormSupport(model);
        return "tunnels/new";
    }

    @PostMapping("/tunnels")
    public String create(@ModelAttribute("form") TunnelForm form, BindingResult binding,
                         Model model, RedirectAttributes redirect, HttpServletResponse response) {
        CurrentUser user = requireMayCreate();
        CreateTunnelRequest request = form.toRequest();
        for (ConstraintViolation<CreateTunnelRequest> v : validator.validate(request)) {
            binding.rejectValue(v.getPropertyPath().toString(), "invalid", v.getMessage());
        }
        if (!binding.hasErrors()) {
            try {
                Tunnel created = tunnels.create(user, request);
                redirect.addFlashAttribute("message", "Tunnel \"" + created.getName() + "\" created.");
                return "redirect:/tunnels/" + created.getId();
            } catch (AddressRejectedException | TunnelOperationException e) {
                model.addAttribute("formError", e.getMessage());
            }
        }
        response.setStatus(HttpStatus.UNPROCESSABLE_ENTITY.value());
        addFormSupport(model);
        return "tunnels/new";
    }

    @GetMapping("/tunnels/{id}")
    public String details(@PathVariable long id,
                          @org.springframework.web.bind.annotation.RequestParam(name = "qr", defaultValue = "0") String qr,
                          Model model) {
        populateDetails(id, model);
        // The QR code is only rendered on explicit request (shoulder-surfing, audit noise).
        model.addAttribute("showQr", "1".equals(qr) && Boolean.TRUE.equals(model.getAttribute("canConfig")));
        return "tunnels/details";
    }

    @PostMapping("/tunnels/{id}/diagnostics")
    public String runDiagnostics(@PathVariable long id, Model model) {
        CurrentUser user = currentUserProvider.require();
        Tunnel tunnel = tunnels.get(user, id);
        DiagnosticsResult result;
        try {
            result = diagnostics.run(tunnel);
        } catch (RuntimeException e) {
            result = new DiagnosticsResult(java.time.Instant.now(), false, null, null, null, null, null, 0, 0, null,
                    "Diagnostics failed. Please try again later.");
        }
        populateDetails(id, model);
        model.addAttribute("showQr", false);
        model.addAttribute("diag", result);
        return "tunnels/details";
    }

    @PostMapping("/tunnels/{id}/enable")
    public String enable(@PathVariable long id, RedirectAttributes redirect) {
        return action(id, redirect, "Tunnel enabled.", user -> tunnels.enable(user, id));
    }

    @PostMapping("/tunnels/{id}/disable")
    public String disable(@PathVariable long id, RedirectAttributes redirect) {
        return action(id, redirect, "Tunnel disabled.", user -> tunnels.disable(user, id));
    }

    @PostMapping("/tunnels/{id}/delete")
    public String delete(@PathVariable long id, @org.springframework.web.bind.annotation.RequestParam(name = "confirm", defaultValue = "false") boolean confirm,
                         RedirectAttributes redirect) {
        if (!confirm) {
            redirect.addFlashAttribute("error", "Please tick \"I understand\" to confirm deletion.");
            return "redirect:/tunnels/" + id;
        }
        CurrentUser user = currentUserProvider.require();
        try {
            tunnels.delete(user, id);
        } catch (TunnelOperationException e) {
            redirect.addFlashAttribute("error", e.getMessage());
            return "redirect:/tunnels/" + id;
        }
        redirect.addFlashAttribute("message", "Tunnel deleted.");
        return "redirect:/";
    }

    // ---- downloads -------------------------------------------------------------------------

    @GetMapping("/tunnels/{id}/config.conf")
    public ResponseEntity<byte[]> wgQuick(@PathVariable long id) {
        Tunnel t = downloadable(id, "wg-quick");
        return text(t, ".conf", clientConfig.wgQuick(t));
    }

    @GetMapping("/tunnels/{id}/networkd.netdev")
    public ResponseEntity<byte[]> netdev(@PathVariable long id) {
        Tunnel t = downloadable(id, "networkd.netdev");
        return text(t, ".netdev", clientConfig.networkdNetdev(t));
    }

    @GetMapping("/tunnels/{id}/networkd.network")
    public ResponseEntity<byte[]> network(@PathVariable long id) {
        Tunnel t = downloadable(id, "networkd.network");
        return text(t, ".network", clientConfig.networkdNetwork(t));
    }

    @GetMapping("/tunnels/{id}/qr.png")
    public ResponseEntity<byte[]> qr(@PathVariable long id) {
        Tunnel t = downloadable(id, "qr");
        return ResponseEntity.ok()
                .contentType(MediaType.IMAGE_PNG)
                .cacheControl(CacheControl.noStore())
                .header("X-Content-Type-Options", "nosniff")
                .body(clientConfig.qrPng(t));
    }

    // ---- helpers ---------------------------------------------------------------------------

    private interface Action {
        void run(CurrentUser user);
    }

    private String action(long id, RedirectAttributes redirect, String success, Action action) {
        CurrentUser user = currentUserProvider.require();
        try {
            action.run(user);
            redirect.addFlashAttribute("message", success);
        } catch (TunnelOperationException e) {
            redirect.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/tunnels/" + id;
    }

    private CurrentUser requireMayCreate() {
        CurrentUser user = currentUserProvider.require();
        if (!user.mayCreate() && !user.admin()) {
            throw new AccessDeniedException("Not allowed to create tunnels");
        }
        return user;
    }

    /**
     * Loads a tunnel for a config download. Configs contain the private key, so only the tunnel's owner
     * (who still holds the creation permission) may download them; administrators are refused.
     * Every successful download is audited.
     */
    private Tunnel downloadable(long id, String format) {
        CurrentUser user = currentUserProvider.require();
        Tunnel tunnel = tunnels.get(user, id);
        if (!user.mayCreate() || !isOwner(user, tunnel)) {
            throw new AccessDeniedException("Only the owner can download the client configuration");
        }
        auditService.record(user.username(), "CONFIG_DOWNLOADED", tunnel.getHexId(), "format=" + format);
        return tunnel;
    }

    private static boolean isOwner(CurrentUser user, Tunnel tunnel) {
        return user.subject() != null && user.subject().equals(tunnel.getOwnerSubject());
    }

    private ResponseEntity<byte[]> text(Tunnel t, String extension, String body) {
        String filename = baseName(t) + extension;
        return ResponseEntity.ok()
                .contentType(new MediaType("text", "plain", StandardCharsets.UTF_8))
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename(filename).build().toString())
                .cacheControl(CacheControl.noStore())
                .header("X-Content-Type-Options", "nosniff")
                .body(body.getBytes(StandardCharsets.UTF_8));
    }

    static String baseName(Tunnel t) {
        return "wgdir-" + t.getHexId().toLowerCase(Locale.ROOT);
    }

    private void populateDetails(long id, Model model) {
        CurrentUser user = currentUserProvider.require();
        Tunnel tunnel = tunnels.get(user, id);
        model.addAttribute("tunnel", tunnel);
        model.addAttribute("endpoint", props.router().endpointHost() + ":" + tunnel.getListenPort());
        boolean owner = isOwner(user, tunnel);
        model.addAttribute("isOwner", owner);
        model.addAttribute("canConfig", owner && user.mayCreate());
        model.addAttribute("isAdmin", user.admin());
        // Owners cannot re-enable tunnels an admin disabled or whose permission was revoked.
        boolean adminOnlyEnable = !tunnel.isEnabled() && tunnel.isApproved()
                && (tunnel.getDisabledReason() == DisabledReason.ADMIN
                || tunnel.getDisabledReason() == DisabledReason.PERMISSION_REVOKED);
        model.addAttribute("canEnable", tunnel.isApproved() && !tunnel.isEnabled() && (user.admin() || !adminOnlyEnable));
        model.addAttribute("adminOnlyEnable", adminOnlyEnable && !user.admin());
        model.addAttribute("fileBase", baseName(tunnel));
        model.addAttribute("events", audit.findTop50ByTunnelHexIdOrderByAtDesc(tunnel.getHexId()));
    }

    private void addFormSupport(Model model) {
        WgDirectorProperties.Addressing a = props.addressing();
        model.addAttribute("available", nullSafe(a.available()));
        model.addAttribute("whitelist", nullSafe(a.whitelist()));
        model.addAttribute("blacklist", nullSafe(a.blacklist()));
        model.addAttribute("minPrefix", a.minUserPrefix());
        String pool = a.autoAllocatePool() == null ? "" : a.autoAllocatePool().strip();
        model.addAttribute("autoPool", pool.isEmpty() ? null : pool);
        model.addAttribute("autoPrefix", a.autoAllocatePrefix());
    }

    private static List<String> nullSafe(List<String> l) {
        return l == null ? List.of() : l;
    }
}
