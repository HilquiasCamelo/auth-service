package com.barberflow.auth.controller;

import com.barberflow.auth.dto.AuthDtos.*;
import com.barberflow.auth.service.AuthService;
import com.nimbusds.jose.jwk.*;
import jakarta.validation.Valid;
import org.springframework.http.*;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;
import java.util.*;

@RestController
public class AuthController {
  private final AuthService auth;
  private final RSAKey rsaKey;
  public AuthController(AuthService auth, RSAKey rsaKey) { this.auth=auth; this.rsaKey=rsaKey; }
  @PostMapping("/api/v1/auth/register") @ResponseStatus(HttpStatus.CREATED)
  Tokens register(@Valid @RequestBody Register request) { return auth.register(request); }
  @PostMapping("/api/v1/auth/login") Tokens login(@Valid @RequestBody Login request) { return auth.login(request); }
  @PostMapping("/api/v1/auth/refresh") Tokens refresh(@Valid @RequestBody Refresh request) { return auth.refresh(request); }
  @PostMapping("/api/v1/auth/logout") @ResponseStatus(HttpStatus.NO_CONTENT)
  void logout(@Valid @RequestBody Logout request) { auth.logout(request); }
  @PutMapping("/api/v1/auth/password") @ResponseStatus(HttpStatus.NO_CONTENT)
  void password(@org.springframework.security.core.annotation.AuthenticationPrincipal Jwt jwt,
                @Valid @RequestBody ChangePassword request) { auth.changePassword(UUID.fromString(jwt.getSubject()), request); }
  @PutMapping("/api/v1/auth/tenant")
  Tokens tenant(@org.springframework.security.core.annotation.AuthenticationPrincipal Jwt jwt,
                @Valid @RequestBody SelectTenant request) {
    return auth.selectTenant(UUID.fromString(jwt.getSubject()), request);
  }
  @PutMapping("/api/v1/auth/admin/users/{id}/access") @ResponseStatus(HttpStatus.NO_CONTENT)
  void access(@PathVariable UUID id, @Valid @RequestBody AccessUpdate request) { auth.updateAccess(id, request); }
  @GetMapping("/.well-known/jwks.json") Map<String,Object> jwks() {
    return new JWKSet(rsaKey.toPublicJWK()).toJSONObject();
  }
}
