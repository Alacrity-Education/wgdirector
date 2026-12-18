package ro.alacrity.wgdirector.domain;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

public interface TunnelRepository extends JpaRepository<Tunnel, Long> {
    List<Tunnel> findByOwnerSubjectOrderByCreatedAtDesc(String ownerSubject);
    List<Tunnel> findAllByOrderByCreatedAtDesc();
    List<Tunnel> findByEnabledTrue();
    List<Tunnel> findByOwnerSubjectAndEnabledTrue(String ownerSubject);
    Optional<Tunnel> findByHexId(String hexId);
    boolean existsByHexId(String hexId);
    boolean existsByListenPort(int listenPort);
    long countByOwnerSubject(String ownerSubject);
    long countByOwnerSubjectAndApprovedFalse(String ownerSubject);
    List<Tunnel> findByRouterCleanupPendingTrue();
}
