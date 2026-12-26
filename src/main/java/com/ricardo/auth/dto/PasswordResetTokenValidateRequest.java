package com.ricardo.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.ToString;

/**
 * Request DTO for validating a password reset token supplied in the request body
 * (preferred over URL path tokens to avoid leakage in HTTP access logs).
 */
@Data
@ToString(exclude = {"token"})
@AllArgsConstructor
@NoArgsConstructor
public class PasswordResetTokenValidateRequest {

    @NotBlank(message = "Token is required")
    @Size(min = 1, max = 255, message = "Invalid token format")
    private String token;
}
