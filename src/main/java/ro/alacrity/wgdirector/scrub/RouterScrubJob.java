package ro.alacrity.wgdirector.scrub;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Nightly trigger for {@link RouterScrubService}. Cron "-" disables it. */
@Component
public class RouterScrubJob {
    private static final Logger log = LoggerFactory.getLogger("ro.alacrity.wgdirector.scrub");
    private final RouterScrubService service;

    public RouterScrubJob(RouterScrubService service) {
        this.service = service;
    }

    @Scheduled(cron = "${wgdirector.scrub.cron:0 30 3 * * *}")
    public void run() {
        try {
            service.scrub();
        } catch (RuntimeException e) {
            log.error("Router scrub crashed: {}", e.toString());
        }
    }
}
