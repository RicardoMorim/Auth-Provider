package com.ricardo.auth.controller;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Exposes an endpoint for SPA/browser clients to bootstrap the CSRF token using the shared {@link CsrfTokenRepository}.
 */
@Slf4j
@RestController
@ConditionalOnProperty(prefix = "ricardo.auth.security", name = "endpoints-enabled", havingValue = "true", matchIfMissing = true)
@Tag(name = "CSRF", description = "CSRF Token generation. Before making any non GET request, get the token and use it in a header called 'X-XSRF-TOKEN'")
public class CSRFController {

    private final CsrfTokenRepository csrfTokenRepository;

    /**
     * Default no-arg constructor for standalone unit testing.
     */
    public CSRFController() {
        this(CookieCsrfTokenRepository.withHttpOnlyFalse());
    }

    /**
     * Instantiates a CSRFController backed by the configured {@link CsrfTokenRepository}.
     *
     * @param csrfTokenRepository the shared CSRF token repository
     */
    @Autowired
    public CSRFController(CsrfTokenRepository csrfTokenRepository) {
        this.csrfTokenRepository = csrfTokenRepository != null
                ? csrfTokenRepository
                : CookieCsrfTokenRepository.withHttpOnlyFalse();
    }

    /**
     * Gets csrf token.
     *
     * @param request  the request
     * @param response the response
     * @return the csrf token metadata
     */
    @Operation(
            summary = "Get CSRF token",
            description = "Generates and returns a CSRF token for subsequent requests. The token should be sent in the 'X-XSRF-TOKEN' header."
    )
    @ApiResponses(value = {
            @ApiResponse(
                    responseCode = "200",
                    description = "CSRF token generated successfully",
                    content = @Content(
                            mediaType = "application/json",
                            schema = @Schema(
                                    example = "{\"token\": \"abc123\", \"headerName\": \"X-XSRF-TOKEN\", \"parameterName\": \"_csrf\"}"
                            )
                    )
            )
    })
    @GetMapping("/api/csrf-token")
    public ResponseEntity<Map<String, String>> getCsrfToken(HttpServletRequest request, HttpServletResponse response) {
        CsrfToken csrfToken = (CsrfToken) request.getAttribute(CsrfToken.class.getName());

        if (csrfToken == null) {
            csrfToken = csrfTokenRepository.generateToken(request);
            csrfTokenRepository.saveToken(csrfToken, request, response);
        }

        Map<String, String> tokenInfo = Map.of(
                "token", csrfToken.getToken(),
                "headerName", csrfToken.getHeaderName(),
                "parameterName", csrfToken.getParameterName()
        );

        return ResponseEntity.ok(tokenInfo);
    }
}
