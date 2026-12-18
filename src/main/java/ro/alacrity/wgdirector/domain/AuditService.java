package ro.alacrity.wgdirector.domain;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditService {
    private static final Logger log = LoggerFactory.getLogger("AUDIT");
    private final AuditEventRepository repository;

    public AuditService(AuditEventRepository repository) {
        this.repository = repository;
    }

    /** Records an audit event in its own transaction so it survives a rollback of the caller. */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(String actor, String action, String tunnelHexId, String details) {
        log.info("actor={} action={} tunnel={} {}", actor, action, tunnelHexId, details == null ? "" : details);
        repository.save(new AuditEvent(actor, action, tunnelHexId, details));
    }
}
