package ro.alacrity.wgdirector.domain;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

public interface AuditEventRepository extends JpaRepository<AuditEvent, Long> {
    List<AuditEvent> findTop200ByOrderByAtDesc();
    List<AuditEvent> findTop50ByTunnelHexIdOrderByAtDesc(String tunnelHexId);
}
