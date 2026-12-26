package com.ricardo.auth.config;

import com.ricardo.auth.domain.exceptions.DuplicateResourceException;
import com.ricardo.auth.domain.exceptions.ResourceNotFoundException;
import com.ricardo.auth.domain.exceptions.TokenExpiredException;
import com.ricardo.auth.dto.ErrorResponse;
import com.ricardo.auth.helper.LogSanitizer;
import jakarta.validation.ConstraintViolationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.context.request.WebRequest;

/**
 * The type Global exception handler.
 */
@ControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger logger = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    /**
     * Handle validation exceptions response entity.
     *
     * @param ex the ex
     * @return the response entity
     */
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ErrorResponse> handleValidationExceptions(MethodArgumentNotValidException ex) {
        StringBuilder message = new StringBuilder("Validation failed: ");
        ex.getBindingResult().getFieldErrors().forEach(error ->
                message.append(error.getField()).append(" ").append(error.getDefaultMessage()).append("; ")
        );

        return ResponseEntity.badRequest()
                .body(new ErrorResponse(message.toString()));
    }

    /**
     * Handle constraint violation exceptions (e.g., @Email validation on path variables).
     * Avoids exposing full Java method/parameter paths.
     * Returns 400 Bad Request.
     *
     * @param ex the ex
     * @return the response entity
     */
    @ExceptionHandler(ConstraintViolationException.class)
    public ResponseEntity<ErrorResponse> handleConstraintViolationException(ConstraintViolationException ex) {
        StringBuilder message = new StringBuilder("Validation failed: ");
        ex.getConstraintViolations().forEach(violation -> {
            String path = violation.getPropertyPath() != null ? violation.getPropertyPath().toString() : "";
            int lastDot = path.lastIndexOf('.');
            String field = lastDot >= 0 ? path.substring(lastDot + 1) : path;
            if (!field.isEmpty()) {
                message.append(field).append(" ");
            }
            message.append(violation.getMessage()).append("; ");
        });

        return ResponseEntity.badRequest()
                .body(new ErrorResponse(message.toString()));
    }

    /**
     * Handle malformed json response entity.
     *
     * @param ex the ex
     * @return the response entity
     */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ErrorResponse> handleMalformedJson(HttpMessageNotReadableException ex) {
        return ResponseEntity.badRequest()
                .body(new ErrorResponse("Malformed request"));
    }

    /**
     * Handles domain-specific resource not found exceptions without echoing internal/PII details.
     * Returns 404 Not Found.
     *
     * @param ex      the ex
     * @param request the request
     * @return the response entity
     */
    @ExceptionHandler(ResourceNotFoundException.class)
    public ResponseEntity<ErrorResponse> handleResourceNotFoundException(ResourceNotFoundException ex, WebRequest request) {
        logger.debug("Resource not found: {}", LogSanitizer.sanitize(ex.getMessage()));
        ErrorResponse errorResponse = new ErrorResponse("Resource not found.");
        return new ResponseEntity<>(errorResponse, HttpStatus.NOT_FOUND);
    }

    /**
     * Handles domain-specific duplicate resource exceptions without leaking account identifiers.
     * Returns 409 Conflict.
     *
     * @param ex      the ex
     * @param request the request
     * @return the response entity
     */
    @ExceptionHandler(DuplicateResourceException.class)
    public ResponseEntity<ErrorResponse> handleDuplicateResourceException(DuplicateResourceException ex, WebRequest request) {
        logger.debug("Duplicate resource conflict: {}", LogSanitizer.sanitize(ex.getMessage()));
        ErrorResponse errorResponse = new ErrorResponse("Resource already exists.");
        return new ResponseEntity<>(errorResponse, HttpStatus.CONFLICT);
    }

    /**
     * Handles database unique/foreign-key constraint violations cleanly as 409 Conflict.
     *
     * @param ex      the ex
     * @param request the request
     * @return the response entity
     */
    @ExceptionHandler(DataIntegrityViolationException.class)
    public ResponseEntity<ErrorResponse> handleDataIntegrityViolationException(DataIntegrityViolationException ex, WebRequest request) {
        logger.warn("Data integrity violation: {}", LogSanitizer.sanitize(ex.getMessage()));
        ErrorResponse errorResponse = new ErrorResponse("Resource conflict.");
        return new ResponseEntity<>(errorResponse, HttpStatus.CONFLICT);
    }

    /**
     * Handles optimistic locking conflicts cleanly as 409 Conflict.
     *
     * @param ex      the ex
     * @param request the request
     * @return the response entity
     */
    @ExceptionHandler(OptimisticLockingFailureException.class)
    public ResponseEntity<ErrorResponse> handleOptimisticLockingFailureException(OptimisticLockingFailureException ex, WebRequest request) {
        logger.warn("Optimistic locking conflict: {}", LogSanitizer.sanitize(ex.getMessage()));
        ErrorResponse errorResponse = new ErrorResponse("Resource was modified concurrently. Please retry.");
        return new ResponseEntity<>(errorResponse, HttpStatus.CONFLICT);
    }

    /**
     * Handles expired token exceptions.
     * Returns 401 Unauthorized.
     *
     * @param ex      the ex
     * @param request the request
     * @return the response entity
     */
    @ExceptionHandler(TokenExpiredException.class)
    public ResponseEntity<ErrorResponse> handleTokenExpiredException(TokenExpiredException ex, WebRequest request) {
        logger.debug("Token expired: {}", LogSanitizer.sanitize(ex.getMessage()));
        ErrorResponse errorResponse = new ErrorResponse("Authentication failed.");
        return new ResponseEntity<>(errorResponse, HttpStatus.UNAUTHORIZED);
    }

    /**
     * Handles validation exceptions from value objects (e.g., invalid email format).
     * Filters out messages that appear to expose internal Java class/package details.
     * Returns 400 Bad Request.
     *
     * @param ex      the ex
     * @param request the request
     * @return the response entity
     */
    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<ErrorResponse> handleIllegalArgumentException(IllegalArgumentException ex, WebRequest request) {
        String rawMessage = ex.getMessage();
        String safeMessage = isSafeClientMessage(rawMessage)
                ? LogSanitizer.sanitize(rawMessage)
                : "Invalid request parameter.";
        ErrorResponse errorResponse = new ErrorResponse(safeMessage);
        return new ResponseEntity<>(errorResponse, HttpStatus.BAD_REQUEST);
    }

    /**
     * Handle security exception response entity.
     *
     * @param ex      the ex
     * @param request the request
     * @return the response entity
     */
    @ExceptionHandler(SecurityException.class)
    public ResponseEntity<ErrorResponse> handleSecurityException(SecurityException ex, WebRequest request) {
        ErrorResponse errorResponse = new ErrorResponse("Insufficient permissions.");
        return new ResponseEntity<>(errorResponse, HttpStatus.FORBIDDEN);
    }

    /**
     * Handles access denied exceptions from Spring Security (authorization).
     * Returns 403 Forbidden.
     *
     * @param ex      the ex
     * @param request the request
     * @return the response entity
     */
    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ErrorResponse> handleAccessDeniedException(AccessDeniedException ex, WebRequest request) {
        ErrorResponse errorResponse = new ErrorResponse("Access Denied: You do not have permission to perform this action.");
        return new ResponseEntity<>(errorResponse, HttpStatus.FORBIDDEN);
    }

    /**
     * Handles authentication exceptions from Spring Security (e.g., bad credentials).
     * Returns 401 Unauthorized.
     *
     * @param ex      the ex
     * @param request the request
     * @return the response entity
     */
    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<ErrorResponse> handleAuthenticationException(AuthenticationException ex, WebRequest request) {
        ErrorResponse errorResponse = new ErrorResponse("Authentication failed.");
        return new ResponseEntity<>(errorResponse, HttpStatus.UNAUTHORIZED);
    }

    /**
     * Generic fallback handler for all other exceptions.
     * Logs the error and returns 500 Internal Server Error to avoid leaking implementation details.
     *
     * @param ex      the ex
     * @param request the request
     * @return the response entity
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<ErrorResponse> handleGlobalException(Exception ex, WebRequest request) {
        // Cross-version Spring Data 3 (mapping) / Spring Data 4 (core) compatibility for PropertyReferenceException
        if (ex != null && "PropertyReferenceException".equals(ex.getClass().getSimpleName())) {
            logger.debug("Invalid property reference in request: {}", LogSanitizer.sanitize(ex.getMessage()));
            return ResponseEntity.badRequest()
                    .body(new ErrorResponse("Invalid sort or filter property."));
        }
        logger.error("An unexpected error occurred: ", ex);
        ErrorResponse errorResponse = new ErrorResponse("An internal server error occurred. Please try again later.");
        return new ResponseEntity<>(errorResponse, HttpStatus.INTERNAL_SERVER_ERROR);
    }

    private static boolean isSafeClientMessage(String message) {
        if (message == null || message.isBlank() || message.length() > 200) {
            return false;
        }
        return !message.contains("com.")
                && !message.contains("org.")
                && !message.contains("java.")
                && !message.contains("jakarta.")
                && !message.contains("SQL")
                && !message.contains("Exception");
    }
}