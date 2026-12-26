package com.ricardo.auth.dto;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.ToString;

/**
 * Request DTO for completing a password reset with the token supplied in the request body
 * (preferred over URL path tokens to avoid leakage in HTTP access logs and browser history).
 */
@Data
@ToString(exclude = {"token", "password", "confirmPassword"})
@AllArgsConstructor
@NoArgsConstructor
public class PasswordResetBodyCompleteRequest {

    @NotBlank(message = "Token is required")
    @Size(min = 1, max = 255, message = "Invalid token format")
    private String token;

    @NotBlank(message = "Password is required")
    @Size(min = 1, max = 256, message = "Password must not exceed 256 characters")
    private String password;

    @Size(max = 256, message = "Password confirmation must not exceed 256 characters")
    private String confirmPassword;

    @AssertTrue(message = "Password and confirmation do not match")
    @JsonIgnore
    public boolean isPasswordConfirmed() {
        return password != null && password.equals(confirmPassword);
    }
}
