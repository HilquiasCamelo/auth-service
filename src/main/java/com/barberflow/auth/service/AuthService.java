package com.barberflow.auth.service;

import com.barberflow.auth.dto.AuthDtos.*;
import com.barberflow.auth.entity.*;
import com.barberflow.auth.repository.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;

@Service
@Transactional
public class AuthService {
  private final UserAccountRepository users;
  private final RefreshSessionRepository sessions;
  private final PasswordEncoder passwords;
  private final JwtEncoder encoder;
  private final Duration accessTtl;
  private final Duration refreshTtl;

  public AuthService(UserAccountRepository users, RefreshSessionRepository sessions, PasswordEncoder passwords,
      JwtEncoder encoder, @Value("${auth.access-ttl:PT15M}") Duration accessTtl,
      @Value("${auth.refresh-ttl:P30D}") Duration refreshTtl) {
    this.users=users; this.sessions=sessions; this.passwords=passwords; this.encoder=encoder;
    this.accessTtl=accessTtl; this.refreshTtl=refreshTtl;
  }
  public Tokens register(Register request) {
    var email = request.email().trim().toLowerCase(Locale.ROOT);
    if (users.existsByEmailIgnoreCase(email)) throw new IllegalArgumentException("Email already registered");
    var user = users.save(UserAccount.builder().id(UUID.randomUUID()).email(email)
      .passwordHash(passwords.encode(request.password())).displayName(request.name().trim())
      .enabled(true).roles(new HashSet<>(Set.of("CUSTOMER"))).createdAt(Instant.now()).build());
    return issue(user, "registration");
  }
  public Tokens login(Login request) {
    var user = users.findByEmailIgnoreCase(request.email()).orElseThrow(() -> new BadCredentialsException("Invalid credentials"));
    if (!user.isEnabled() || !passwords.matches(request.password(), user.getPasswordHash()))
      throw new BadCredentialsException("Invalid credentials");
    return issue(user, request.device());
  }
  public Tokens refresh(Refresh request) {
    var tokenHash = hash(request.refreshToken());
    var session = sessions.findByTokenHashAndRevokedFalse(tokenHash)
      .filter(s -> s.getExpiresAt().isAfter(Instant.now()))
      .orElseThrow(() -> new BadCredentialsException("Invalid refresh token"));
    session.setRevoked(true);
    return issue(users.findById(session.getUserId()).orElseThrow(), request.device());
  }
  public void logout(Logout request) {
    sessions.findByTokenHashAndRevokedFalse(hash(request.refreshToken())).ifPresent(s -> s.setRevoked(true));
  }
  public void changePassword(UUID userId, ChangePassword request) {
    var user = users.findById(userId).orElseThrow();
    if (!passwords.matches(request.currentPassword(), user.getPasswordHash())) throw new BadCredentialsException("Invalid password");
    user.setPasswordHash(passwords.encode(request.newPassword()));
  }
  public Tokens selectTenant(UUID userId, SelectTenant request) {
    var user = users.findById(userId).orElseThrow();
    if (!user.getRoles().equals(Set.of("CUSTOMER"))) {
      throw new org.springframework.security.access.AccessDeniedException("Only customers may select a tenant");
    }
    user.setTenantId(request.tenantId().trim());
    return issue(user, request.device());
  }
  public void updateAccess(UUID userId, AccessUpdate request) {
    var user = users.findById(userId).orElseThrow();
    user.setRoles(new HashSet<>(request.roles()));
    user.setTenantId(request.tenantId() == null || request.tenantId().isBlank() ? null : request.tenantId().trim());
    sessions.findAll().stream().filter(session -> session.getUserId().equals(userId))
      .forEach(session -> session.setRevoked(true));
  }
  private Tokens issue(UserAccount user, String device) {
    var now = Instant.now(); var expires = now.plus(accessTtl);
    var claims = JwtClaimsSet.builder().issuer("barberflow-auth").issuedAt(now).expiresAt(expires)
      .subject(user.getId().toString()).claim("email", user.getEmail()).claim("roles", user.getRoles());
    if (user.getTenantId() != null) claims.claim("tenant_id", user.getTenantId());
    var access = encoder.encode(JwtEncoderParameters.from(JwsHeader.with(() -> "RS256").build(), claims.build())).getTokenValue();
    var refresh = UUID.randomUUID() + "." + UUID.randomUUID();
    sessions.save(RefreshSession.builder().id(UUID.randomUUID()).userId(user.getId()).tokenHash(hash(refresh))
      .expiresAt(now.plus(refreshTtl)).revoked(false).device(device).createdAt(now).build());
    return new Tokens("Bearer", access, accessTtl.toSeconds(), refresh, Set.copyOf(user.getRoles()), user.getTenantId());
  }
  private String hash(String value) {
    try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8))); }
    catch (Exception ex) { throw new IllegalStateException(ex); }
  }
}
