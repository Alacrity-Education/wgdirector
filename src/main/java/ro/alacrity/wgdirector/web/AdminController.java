package ro.alacrity.wgdirector.web;

import java.util.List;
import java.util.Locale;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import ro.alacrity.wgdirector.domain.AppUser;
import ro.alacrity.wgdirector.domain.AppUserRepository;
import ro.alacrity.wgdirector.domain.AuditEventRepository;
import ro.alacrity.wgdirector.domain.Tunnel;
import ro.alacrity.wgdirector.security.CurrentUser;
import ro.alacrity.wgdirector.security.CurrentUserProvider;
import ro.alacrity.wgdirector.tunnel.TunnelOperationException;
import ro.alacrity.wgdirector.tunnel.TunnelService;

/** Administrator overview. Authorization is enforced here as well as in the security configuration. */
@Controller
public class AdminController {

    private final TunnelService tunnels;
    private final CurrentUserProvider currentUserProvider;
    private final AppUserRepository users;
    private final AuditEventRepository audit;
    private final ObjectProvider<AdminActions> actions;

    public AdminController(TunnelService tunnels, CurrentUserProvider currentUserProvider, AppUserRepository users,
                           AuditEventRepository audit, ObjectProvider<AdminActions> actions) {
        this.tunnels = tunnels;
        this.currentUserProvider = currentUserProvider;
        this.users = users;
        this.audit = audit;
        this.actions = actions;
    }

    @GetMapping("/admin")
    public String admin(@RequestParam(required = false) String owner, @RequestParam(required = false) String status,
                        Model model) {
        CurrentUser admin = requireAdmin();
        String ownerFilter = owner == null ? "" : owner.trim().toLowerCase(Locale.ROOT);
        String statusFilter = status == null ? "" : status;
        List<Tunnel> filtered = tunnels.listAll(admin).stream()
                .filter(t -> ownerFilter.isEmpty() || t.getOwnerUsername().toLowerCase(Locale.ROOT).contains(ownerFilter))
                .filter(t -> switch (statusFilter) {
                    case "enabled" -> t.isEnabled();
                    case "disabled" -> !t.isEnabled();
                    case "pinned" -> t.isPinned();
                    default -> true;
                })
                .toList();
        List<AppUser> userList = users.findAll().stream()
                .sorted(java.util.Comparator.comparing(AppUser::getUsername, String.CASE_INSENSITIVE_ORDER)).toList();
        model.addAttribute("tunnels", filtered);
        model.addAttribute("users", userList);
        model.addAttribute("pending", tunnels.listAll(admin).stream().filter(t -> !t.isApproved()).toList());
        model.addAttribute("events", audit.findTop200ByOrderByAtDesc());
        model.addAttribute("owner", owner == null ? "" : owner);
        model.addAttribute("status", statusFilter);
        model.addAttribute("actionsAvailable", actions.getIfAvailable() != null);
        return "admin";
    }

    @PostMapping("/admin/tunnels/{id}/pin")
    public String pin(@PathVariable long id, RedirectAttributes redirect) {
        return pinned(id, true, redirect);
    }

    @PostMapping("/admin/tunnels/{id}/unpin")
    public String unpin(@PathVariable long id, RedirectAttributes redirect) {
        return pinned(id, false, redirect);
    }

    @PostMapping("/admin/tunnels/{id}/approve")
    public String approve(@PathVariable long id, @RequestHeader(value = "Referer", required = false) String referer,
                          RedirectAttributes redirect) {
        CurrentUser admin = requireAdmin();
        try {
            tunnels.approve(admin, id);
            redirect.addFlashAttribute("message", "Tunnel approved and enabled.");
        } catch (TunnelOperationException e) {
            redirect.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:" + approveTarget(referer, id);
    }

    /** Only /admin or this tunnel's page are valid targets; anything else falls back to /admin. */
    static String approveTarget(String referer, long id) {
        if (referer != null) {
            try {
                String path = java.net.URI.create(referer).getPath();
                if (("/tunnels/" + id).equals(path)) {
                    return "/tunnels/" + id;
                }
            } catch (IllegalArgumentException ignored) {
                // fall through to default
            }
        }
        return "/admin";
    }

    @PostMapping("/admin/scrub")
    public String scrub(RedirectAttributes redirect) {
        return run(redirect, "Scrub finished", AdminActions::runScrub);
    }

    @PostMapping("/admin/membership-check")
    public String membership(RedirectAttributes redirect) {
        return run(redirect, "Membership check finished", AdminActions::runMembershipCheck);
    }

    private String pinned(long id, boolean pinned, RedirectAttributes redirect) {
        CurrentUser admin = requireAdmin();
        try {
            tunnels.setPinned(admin, id, pinned);
            redirect.addFlashAttribute("message", pinned ? "Tunnel pinned." : "Tunnel unpinned.");
        } catch (TunnelOperationException e) {
            redirect.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/admin";
    }

    private String run(RedirectAttributes redirect, String prefix, java.util.function.Function<AdminActions, String> call) {
        requireAdmin();
        AdminActions a = actions.getIfAvailable();
        if (a == null) {
            redirect.addFlashAttribute("error", "This action is not available.");
        } else {
            try {
                String result = call.apply(a);
                redirect.addFlashAttribute("message", prefix + (result == null || result.isBlank() ? "." : ": " + result));
            } catch (RuntimeException e) {
                redirect.addFlashAttribute("error", "Action failed: " + (e.getMessage() == null ? "unexpected error" : e.getMessage()));
            }
        }
        return "redirect:/admin";
    }

    private CurrentUser requireAdmin() {
        CurrentUser user = currentUserProvider.require();
        if (!user.admin()) {
            throw new AccessDeniedException("Administrator only");
        }
        return user;
    }
}
