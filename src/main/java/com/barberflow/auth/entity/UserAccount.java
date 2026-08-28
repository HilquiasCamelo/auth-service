package com.barberflow.auth.entity;

import jakarta.persistence.*;
import lombok.*;
import java.time.Instant;
import java.util.*;

@Entity
@Table(name = "user_accounts")
@Getter @Setter @Builder @NoArgsConstructor @AllArgsConstructor
public class UserAccount {
  @Id private UUID id;
  @Column(nullable = false, unique = true, length = 190) private String email;
  @Column(nullable = false) private String passwordHash;
  @Column(nullable = false, length = 120) private String displayName;
  @Column(nullable = false) private boolean enabled;
  @ElementCollection(fetch = FetchType.EAGER)
  @CollectionTable(name = "user_roles", joinColumns = @JoinColumn(name = "user_id"))
  @Column(name = "role", nullable = false)
  @Builder.Default private Set<String> roles = new HashSet<>();
  @Column(length = 80) private String tenantId;
  @Column(nullable = false, updatable = false) private Instant createdAt;
  private Instant emailConfirmedAt;
}
