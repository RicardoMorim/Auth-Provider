# API Documentation with Swagger

## Overview

The Auth Provider includes comprehensive OpenAPI 3.0 documentation with Swagger UI for easy API testing and integration.
The system uses **secure HTTP-only cookie authentication** for maximum security and seamless browser integration.

## Accessing Swagger UI

OpenAPI / Swagger UI endpoints require authentication by default (`ricardo.auth.openapi.public-access=false`). For local development, enable public access in your `dev` profile:

```yaml
ricardo:
  auth:
    openapi:
      public-access: true
```

After starting your Spring Boot application, you can access the Swagger UI at:

- **Development**: `http://localhost:8080/swagger-ui/index.html`
- **OpenAPI JSON**: `http://localhost:8080/v3/api-docs`

## 🍪 Cookie Authentication

**How it works:**

- JWT tokens are stored as secure HTTP-only cookies
- Cookies are automatically sent by the browser with each request
- Tokens are protected with `httpOnly=true`, `secure=true`, and `sameSite=Strict`
- Mitigates token theft via XSS (httpOnly). XSS can still trigger actions—use CSP, rigorous input/output encoding, and
  CSRF protections.
- CORS enables cross-origin access patterns but is not a security control by itself.

**Configuration:**

- Access token cookie: `access_token` (path: `/`)
- Refresh token cookie: `refresh_token` (path: `/api/auth`)
- All cookies use maximum security settings when HTTPS is enabled

**In Swagger UI:**

1. Use the login endpoint to authenticate
2. Cookies are automatically set and managed by the browser
3. Protected endpoints work automatically (no manual token entry needed)
4. **No "Authorize" button needed** - authentication is seamless

### Example Login Request

```json
{
  "email": "admin@example.com", 
  "password": "securePassword123"
}
```

## Security Features

### Cookie Security Settings

All authentication cookies include:

- **httpOnly=true** - Prevents JavaScript access (XSS protection)
- **secure=true** - Only sent over HTTPS (when HTTPS is enabled)
- **sameSite=Strict** - Helps mitigate CSRF by blocking third‑party requests. If your frontend runs on a different
  origin, use **SameSite=None; Secure** and add a CSRF token.
- **Path restrictions** - Access token for all paths, refresh token only for refresh endpoint### Auto-Configuration

The system automatically configures cookie security based on your settings:

```yaml
ricardo:
  auth:
    cookies:
      access:
        secure: true      # Auto-detected based on HTTPS
        http-only: true   # Always true for security
        same-site: Strict # CSRF protection
        path: /
      refresh:
        secure: true
        http-only: true
        same-site: Strict
        path: /api/auth
```

## 🌐 CORS Support

CORS is automatically configured to work with cookie authentication:

```yaml
# CORS is handled automatically by Spring Security
# Supports:
- Cross-origin requests with credentials
- Preflight request support
- Custom origin patterns
```

### Frontend Integration

```javascript
// All requests automatically include cookies
fetch('/api/auth/me', {
  credentials: 'include'  // Important: include cookies
});

// Login
fetch('/api/auth/login', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ email, password }),
  credentials: 'include'  // Cookies will be set automatically
});
```

## API Endpoints Documentation

### Authentication & Discovery Endpoints

- `GET /api/csrf-token` - Retrieve CSRF token (`XSRF-TOKEN` cookie)
- `GET /api/auth/.well-known/jwks.json` - Public RSA JWK Set (RS256)
- `POST /api/auth/login` - User login with credentials
- `POST /api/auth/refresh` - Refresh JWT token
- `POST /api/auth/logout` - User logout & token revocation
- `GET /api/auth/me` - Get current user information
- `POST /api/auth/revoke` - Revoke token (Admin only)

### User Management Endpoints

- `POST /api/users/create` - Register a new user (public)
- `GET /api/users` - List users with pagination (Admin only)
- `GET /api/users/search` - Search users (Admin only)
- `GET /api/users/{username}` - Get user by username (Owner/Admin)
- `GET /api/users/email/{email}` - Get user by email (Admin only)
- `GET /api/users/exists/{email}` - Check user existence (Admin only)
- `PUT /api/users/update/{username}` - Update user (Owner/Admin)
- `DELETE /api/users/delete/{username}` - Delete user (Owner/Admin)

### Role Management Endpoints (Admin Only)

- `GET /api/users/{username}/roles` - Get user roles
- `POST /api/users/{username}/roles` - Add role to user
- `DELETE /api/users/{username}/roles` - Remove role from user
- `PUT /api/users/{username}/roles/bulk` - Bulk update user roles

### Password Reset Endpoints

- `POST /api/auth/reset-request` - Request password reset
- `GET /api/auth/reset/{token}/validate` - Validate password reset token
- `POST /api/auth/reset/{token}` - Complete password reset

## Security Features

### Role-Based Access Control

- **ADMIN**: Full access to all endpoints
- **USER**: Limited access to own resources
- **Custom Permissions**: USER_READ, USER_WRITE, etc.

### Input Validation

- All endpoints include comprehensive input validation
- Sanitization to prevent injection attacks
- Rate limiting on sensitive operations

### Error Handling

- Standardized error responses
- Security-conscious error messages
- Proper HTTP status codes

## Testing with Postman

You can also import the OpenAPI specification into Postman:

1. Open Postman
2. Click "Import"
3. Use the URL: `http://localhost:8080/v3/api-docs`
4. Postman will automatically create a collection with all endpoints

## Development Notes

### OpenAPI Annotations Used

- `@Tag` - Controller-level grouping
- `@Operation` - Endpoint descriptions
- `@ApiResponses` - Response documentation
- `@Parameter` - Parameter descriptions
- `@SecurityRequirement` - Authentication requirements

### Configuration

- JWT authentication scheme configured
- Multiple server environments supported
- Comprehensive API metadata included

## Common Use Cases

### 1. User Registration Flow

1. Register user via `POST /api/users/create`
2. User logs in via `POST /api/auth/login`
3. User gets profile via `GET /api/auth/me`

### 2. Role Assignment

1. Get user roles via `GET /api/users/{username}/roles`
2. Add role via `POST /api/users/{username}/roles` (with `X-XSRF-TOKEN`)
3. Verify changes via `GET /api/users/{username}/roles`

### 3. Password Reset

1. Request reset via `POST /api/auth/reset-request`
2. Optionally validate token via `GET /api/auth/reset/{token}/validate`
3. Complete reset via `POST /api/auth/reset/{token}`

## Troubleshooting

### Common Issues

- **401 Unauthorized**: Check JWT token format and validity
- **403 Forbidden**: Verify user has required role/permissions
- **404 Not Found**: Confirm endpoint URL and method
- **400 Bad Request**: Check request body format and required fields

## Support

For additional help, refer to:

- [Security Guide](security-guide.md)
- [Getting Started](getting-started.md)
- [Properties Quick Reference](properties-quick-reference.md)
- [API Reference](api-reference.md)
