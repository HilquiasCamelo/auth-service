package com.barberflow.auth.service;

import com.barberflow.auth.dto.AuthDtos.*;
import com.barberflow.auth.entity.RefreshSession;
import com.barberflow.auth.entity.UserAccount;
import com.barberflow.auth.repository.RefreshSessionRepository;
import com.barberflow.auth.repository.UserAccountRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtEncoder;

import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class AuthServiceTest {
  private UserAccountRepository users;
  private RefreshSessionRepository sessions;
  private PasswordEncoder passwords;
  private AuthService service;

  @BeforeEach
  void setUp() {
    users = mock(UserAccountRepository.class);
    sessions = mock(RefreshSessionRepository.class);
    passwords = mock(PasswordEncoder.class);
    JwtEncoder encoder = mock(JwtEncoder.class);
    when(encoder.encode(any())).thenReturn(Jwt.withTokenValue("access-token")
      .header("alg", "RS256").subject(UUID.randomUUID().toString())
      .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(900)).build());
    service = new AuthService(users, sessions, passwords, encoder, Duration.ofMinutes(15), Duration.ofDays(30));
  }

  @Test
  void shouldRegisterNormalizedUserAndCreateSession() {
    when(users.existsByEmailIgnoreCase("user@example.com")).thenReturn(false);
    when(passwords.encode("very-secret")).thenReturn("encoded");
    when(users.save(any())).thenAnswer(invocation -> invocation.getArgument(0));

    var tokens = service.register(new Register("  User Name ", " USER@Example.com ", "very-secret"));

    assertThat(tokens.accessToken()).isEqualTo("access-token");
    assertThat(tokens.roles()).containsExactly("CUSTOMER");
    assertThat(tokens.tenantId()).isNull();
    var user = ArgumentCaptor.forClass(UserAccount.class);
    verify(users).save(user.capture());
    assertThat(user.getValue().getEmail()).isEqualTo("user@example.com");
    assertThat(user.getValue().getDisplayName()).isEqualTo("User Name");
    assertThat(user.getValue().getPasswordHash()).isEqualTo("encoded");
    verify(sessions).save(any(RefreshSession.class));
  }

  @Test
  void shouldRejectDuplicateEmail() {
    when(users.existsByEmailIgnoreCase("user@example.com")).thenReturn(true);

    assertThatThrownBy(() -> service.register(new Register("User", "user@example.com", "very-secret")))
      .isInstanceOf(IllegalArgumentException.class)
      .hasMessageContaining("already registered");
    verify(users, never()).save(any());
  }

  @Test
  void shouldLoginEnabledUserWithCorrectPassword() {
    var user = user(true);
    when(users.findByEmailIgnoreCase("user@example.com")).thenReturn(Optional.of(user));
    when(passwords.matches("very-secret", "encoded")).thenReturn(true);

    assertThat(service.login(new Login("user@example.com", "very-secret", "android")).accessToken())
      .isEqualTo("access-token");
    verify(sessions).save(argThat(session -> session.getDevice().equals("android") && !session.isRevoked()));
  }

  @Test
  void shouldRejectInvalidOrDisabledLogin() {
    when(users.findByEmailIgnoreCase("missing@example.com")).thenReturn(Optional.empty());
    assertThatThrownBy(() -> service.login(new Login("missing@example.com", "wrong", "web")))
      .isInstanceOf(BadCredentialsException.class);

    when(users.findByEmailIgnoreCase("user@example.com")).thenReturn(Optional.of(user(false)));
    assertThatThrownBy(() -> service.login(new Login("user@example.com", "very-secret", "web")))
      .isInstanceOf(BadCredentialsException.class);
    verify(sessions, never()).save(any());
  }

  @Test
  void shouldChangePasswordOnlyWhenCurrentPasswordMatches() {
    var id = UUID.randomUUID();
    var user = user(true);
    when(users.findById(id)).thenReturn(Optional.of(user));
    when(passwords.matches("current", "encoded")).thenReturn(true);
    when(passwords.encode("new-password")).thenReturn("new-encoded");

    service.changePassword(id, new ChangePassword("current", "new-password"));

    assertThat(user.getPasswordHash()).isEqualTo("new-encoded");
  }

  @Test
  void customerCanSelectTenantAndReceivesScopedToken() {
    var id = UUID.randomUUID();
    var user = user(true);
    when(users.findById(id)).thenReturn(Optional.of(user));

    var tokens = service.selectTenant(id, new SelectTenant(" tenant-bravus ", "android"));

    assertThat(user.getTenantId()).isEqualTo("tenant-bravus");
    assertThat(tokens.tenantId()).isEqualTo("tenant-bravus");
  }

  @Test
  void nonCustomerCannotSelectTenant() {
    var id = UUID.randomUUID();
    var user = user(true);
    user.setRoles(new HashSet<>(Set.of("TENANT_ADMIN")));
    when(users.findById(id)).thenReturn(Optional.of(user));

    assertThatThrownBy(() -> service.selectTenant(id, new SelectTenant("tenant-b", "web")))
      .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
  }

  @Test
  void accessUpdateRevokesExistingSessions() {
    var id = UUID.randomUUID();
    var user = user(true);
    user.setId(id);
    var session = RefreshSession.builder().id(UUID.randomUUID()).userId(id).tokenHash("hash")
      .expiresAt(Instant.now().plusSeconds(60)).revoked(false).createdAt(Instant.now()).build();
    when(users.findById(id)).thenReturn(Optional.of(user));
    when(sessions.findAll()).thenReturn(java.util.List.of(session));

    service.updateAccess(id, new AccessUpdate(Set.of("TENANT_ADMIN"), "tenant-a"));

    assertThat(user.getRoles()).containsExactly("TENANT_ADMIN");
    assertThat(user.getTenantId()).isEqualTo("tenant-a");
    assertThat(session.isRevoked()).isTrue();
  }

  private UserAccount user(boolean enabled) {
    return UserAccount.builder().id(UUID.randomUUID()).email("user@example.com").passwordHash("encoded")
      .displayName("User").enabled(enabled).roles(new HashSet<>(Set.of("CUSTOMER")))
      .createdAt(Instant.parse("2026-01-01T00:00:00Z")).build();
  }
}
