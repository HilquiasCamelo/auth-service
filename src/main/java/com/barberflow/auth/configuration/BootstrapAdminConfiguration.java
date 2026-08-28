package com.barberflow.auth.configuration;

import com.barberflow.auth.entity.UserAccount;
import com.barberflow.auth.repository.UserAccountRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;
import java.time.Instant;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

@Configuration
public class BootstrapAdminConfiguration {
  @Bean
  @ConditionalOnProperty(name = "auth.bootstrap-admin.email")
  CommandLineRunner bootstrapSystemAdmin(
      UserAccountRepository users,
      PasswordEncoder passwords,
      @Value("${auth.bootstrap-admin.email}") String configuredEmail,
      @Value("${auth.bootstrap-admin.password}") String password) {
    return args -> {
      if (password.length() < 16) throw new IllegalStateException("Bootstrap admin password must have at least 16 characters");
      var email = configuredEmail.trim().toLowerCase(Locale.ROOT);
      var user = users.findByEmailIgnoreCase(email).orElseGet(() -> UserAccount.builder()
        .id(UUID.randomUUID()).email(email).passwordHash(passwords.encode(password))
        .displayName("System administrator").enabled(true).createdAt(Instant.now()).build());
      user.setRoles(new HashSet<>(Set.of("SYSTEM_ADMIN")));
      user.setTenantId(null);
      users.save(user);
    };
  }
}
