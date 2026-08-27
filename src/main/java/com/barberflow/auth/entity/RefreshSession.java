package com.barberflow.auth.entity;

import jakarta.persistence.*;
import lombok.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "refresh_sessions")
@Getter @Setter @Builder @NoArgsConstructor @AllArgsConstructor
public class RefreshSession {
  @Id private UUID id;
  @Column(nullable = false) private UUID userId;
  @Column(nullable = false, unique = true, length = 64) private String tokenHash;
  @Column(nullable = false) private Instant expiresAt;
  @Column(nullable = false) private boolean revoked;
  @Column(length = 300) private String device;
  @Column(nullable = false, updatable = false) private Instant createdAt;
}
