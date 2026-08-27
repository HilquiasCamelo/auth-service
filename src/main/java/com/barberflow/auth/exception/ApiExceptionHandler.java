package com.barberflow.auth.exception;
import org.springframework.http.*;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.web.bind.annotation.*;
import java.time.Instant;
import java.util.Map;
@RestControllerAdvice
public class ApiExceptionHandler {
  record Problem(Instant timestamp, int status, String detail) {}
  @ExceptionHandler(BadCredentialsException.class) ResponseEntity<Problem> unauthorized(Exception ex) {
    return ResponseEntity.status(401).body(new Problem(Instant.now(),401,ex.getMessage()));
  }
  @ExceptionHandler(IllegalArgumentException.class) ResponseEntity<Problem> conflict(Exception ex) {
    return ResponseEntity.status(409).body(new Problem(Instant.now(),409,ex.getMessage()));
  }
}
