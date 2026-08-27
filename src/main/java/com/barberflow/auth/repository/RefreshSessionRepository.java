package com.barberflow.auth.repository;
import com.barberflow.auth.entity.RefreshSession;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.*;
public interface RefreshSessionRepository extends JpaRepository<RefreshSession, UUID> {
  Optional<RefreshSession> findByTokenHashAndRevokedFalse(String tokenHash);
}
