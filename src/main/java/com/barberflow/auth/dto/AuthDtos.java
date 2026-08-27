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
  public record Tokens(String tokenType, String accessToken, long expiresIn, String refreshToken, Set<String> roles) {}
  public record Message(String message) {}
}
