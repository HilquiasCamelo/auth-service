package com.barberflow.auth.dto;

import jakarta.validation.constraints.*;
import java.util.Set;

public final class AuthDtos {
  private AuthDtos() {}
  public record Register(@NotBlank @Size(max=120) String name, @Email @NotBlank String email,
                         @Size(min=10,max=100) String password) {}
  public record Login(@Email @NotBlank String email, @NotBlank String password, String device) {}
  public record Refresh(@NotBlank String refreshToken, String device) {}
  public record Logout(@NotBlank String refreshToken) {}
  public record ChangePassword(@NotBlank String currentPassword, @Size(min=10,max=100) String newPassword) {}
  public record SelectTenant(@NotBlank @Size(max=80) String tenantId, String device) {}
  public record AccessUpdate(@NotEmpty Set<@Pattern(regexp="CUSTOMER|PROFESSIONAL|TENANT_ADMIN|SYSTEM_ADMIN") String> roles,
                             @Size(max=80) String tenantId) {}
  public record Tokens(String tokenType, String accessToken, long expiresIn, String refreshToken,
                       Set<String> roles, String tenantId) {}
  public record Message(String message) {}
}
