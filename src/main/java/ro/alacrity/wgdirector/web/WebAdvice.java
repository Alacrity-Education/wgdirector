package ro.alacrity.wgdirector.web;

import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import ro.alacrity.wgdirector.security.CurrentUser;
import ro.alacrity.wgdirector.security.CurrentUserProvider;
import ro.alacrity.wgdirector.tunnel.TunnelNotFoundException;
import ro.alacrity.wgdirector.tunnel.TunnelOperationException;

/** Shared model attributes and error mapping for all web controllers. */
@ControllerAdvice(basePackageClasses = WebAdvice.class)
public class WebAdvice {

    private static final ViewFormat FORMAT = new ViewFormat();

    private final CurrentUserProvider currentUserProvider;

    public WebAdvice(CurrentUserProvider currentUserProvider) {
        this.currentUserProvider = currentUserProvider;
    }

    @ModelAttribute("currentUser")
    public CurrentUser currentUser() {
        return currentUserProvider.current().orElse(null);
    }

    @ModelAttribute("fmt")
    public ViewFormat fmt() {
        return FORMAT;
    }

    @ExceptionHandler(TunnelNotFoundException.class)
    public ModelAndView notFound() {
        return page("error/404", HttpStatus.NOT_FOUND);
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ModelAndView denied() {
        return page("access-denied", HttpStatus.FORBIDDEN);
    }

    /** Fallback for operation failures not handled inside a controller action. */
    @ExceptionHandler(TunnelOperationException.class)
    public String operationFailed(TunnelOperationException e, RedirectAttributes redirect) {
        redirect.addFlashAttribute("error", e.getMessage());
        return "redirect:/";
    }

    private ModelAndView page(String view, HttpStatus status) {
        ModelAndView mav = new ModelAndView(view);
        mav.setStatus(status);
        mav.addObject("currentUser", currentUser());
        mav.addObject("fmt", FORMAT);
        return mav;
    }
}
