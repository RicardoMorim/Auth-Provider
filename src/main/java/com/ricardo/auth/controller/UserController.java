package com.ricardo.auth.controller;

import com.ricardo.auth.core.Role;
import com.ricardo.auth.core.UserService;
import com.ricardo.auth.domain.user.AuthUser;
import com.ricardo.auth.dto.CreateUserRequestDTO;
import com.ricardo.auth.dto.UpdateUserRequestDTO;
import com.ricardo.auth.dto.UserDTO;
import com.ricardo.auth.dto.UserDTOMapper;
import com.ricardo.auth.factory.AuthUserFactory;
import com.ricardo.auth.helper.IdConverter;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.data.domain.*;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The type User controller.
 *
 * @param <U>  the type parameter
 * @param <R>  the type parameter
 * @param <ID> the type parameter
 */
@RestController
@RequestMapping("/api/users")
@Validated
@Tag(name = "User Management", description = "User CRUD operations")
public class UserController<U extends AuthUser<ID, R>, R extends Role, ID> implements UserApiEndpoint {

    private static final Map<String, String> ALLOWED_SORT_FIELDS = Map.of(
            "id", "id",
            "username", "username",
            "email", "email",
            "createdat", "createdAt",
            "created_at", "createdAt",
            "updatedat", "updatedAt",
            "updated_at", "updatedAt"
    );

    private final UserService<U, R, ID> userService;
    private final AuthUserFactory<U, R, ID> userBuilder;
    private final IdConverter<ID> idConverter;

    /**
     * Instantiates a new User controller.
     *
     * @param userService the user service
     * @param userBuilder the user builder
     * @param idConverter the id converter
     */
    public UserController(UserService<U, R, ID> userService, AuthUserFactory<U, R, ID> userBuilder, IdConverter<ID> idConverter) {
        this.userService = userService;
        this.userBuilder = userBuilder;
        this.idConverter = idConverter;
    }

    /**
     * Create user response entity.
     *
     * @param request the request
     * @return the response entity
     */
    @PostMapping("/create")
    public ResponseEntity<UserDTO> createUser(
            @Parameter(description = "User creation request", required = true)
            @Valid @RequestBody CreateUserRequestDTO request) {
        U user = userBuilder.create(request);
        U newUser = userService.createUser(user);
        return ResponseEntity.status(HttpStatus.CREATED).body(UserDTOMapper.toDTO(newUser));
    }

    /**
     * Gets user by email.
     *
     * @param email the email
     * @return the user by email
     */
    @GetMapping("/email/{email}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<UserDTO> getUserByEmail(
            @Parameter(description = "User email address", required = true)
            @PathVariable @Email @Size(max = 254) String email) {
        U user = userService.getUserByEmail(email.trim().toLowerCase(Locale.ROOT));
        return ResponseEntity.ok(UserDTOMapper.toDTO(user));
    }

    /**
     * Gets user by id.
     *
     * @param username the username
     * @return the user by id
     */
    @GetMapping("/{username}")
    @PreAuthorize("hasRole('ADMIN') or @userSecurityService.isOwnerUsername(authentication.name, #username)")
    public ResponseEntity<UserDTO> getUserById(@PathVariable @Size(min = 1, max = 50) String username) {
        U user = userService.getUserByUserName(username.trim().toLowerCase(Locale.ROOT));
        return ResponseEntity.ok(UserDTOMapper.toDTO(user));
    }

    /**
     * User exists response entity.
     *
     * @param email the email
     * @return the response entity
     */
    @GetMapping("/exists/{email}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Boolean> userExists(@PathVariable @Email @Size(max = 254) String email) {
        boolean exists = userService.userExists(email.trim().toLowerCase(Locale.ROOT));
        return ResponseEntity.ok(exists);
    }

    /**
     * Update user response entity.
     *
     * @param request        the request
     * @param username       the username
     * @param authentication the authentication
     * @return the response entity
     */
    @PutMapping("/update/{username}")
    @PreAuthorize("hasRole('ADMIN') or @userSecurityService.isOwnerUsername(authentication.name, #username)")
    public ResponseEntity<UserDTO> updateUser(
            @Valid @RequestBody UpdateUserRequestDTO request,
            @PathVariable("username") @Size(min = 1, max = 50) String username,
            Authentication authentication) {
        U existingUser = userService.getUserByUserName(username.trim().toLowerCase(Locale.ROOT));
        if (existingUser == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
        }
        ID id = existingUser.getId();
        U updatedUser = userService.updateEmailAndUsername(id, request.getEmail(), request.getUsername());
        return ResponseEntity.ok(UserDTOMapper.toDTO(updatedUser));
    }

    /**
     * Delete user response entity.
     *
     * @param username       the username
     * @param authentication the authentication
     * @return the response entity
     */
    @DeleteMapping("/delete/{username}")
    @PreAuthorize("hasRole('ADMIN') or @userSecurityService.isOwnerUsername(authentication.name, #username)")
    public ResponseEntity<Void> deleteUser(
            @PathVariable @Size(min = 1, max = 50) String username,
            Authentication authentication) {
        userService.deleteUserByUsername(username.trim().toLowerCase(Locale.ROOT));
        return ResponseEntity.noContent().build();
    }

    /**
     * Gets all users.
     *
     * @param page          the page
     * @param size          the size
     * @param sortBy        the sort by
     * @param sortDir       the sort dir
     * @param username      the username
     * @param email         the email
     * @param role          the role
     * @param createdAfter  the created after
     * @param createdBefore the created before
     * @return the all users
     */
    @GetMapping
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(
            summary = "Get all users",
            description = "Returns a paginated list of users with optional filters",
            security = @SecurityRequirement(name = "CookieAuth"),
            parameters = {
                    @Parameter(name = "page", description = "Page number (0-based)", schema = @Schema(defaultValue = "0")),
                    @Parameter(name = "size", description = "Page size (1-100)", schema = @Schema(defaultValue = "20")),
                    @Parameter(name = "sortBy", description = "Sort field (id, username, email, createdAt, updatedAt)", schema = @Schema(defaultValue = "id")),
                    @Parameter(name = "sortDir", description = "Sort direction (asc/desc)", schema = @Schema(defaultValue = "asc")),
                    @Parameter(name = "username", description = "Username filter (exact match or use 'contains:' prefix for partial match)"),
                    @Parameter(name = "email", description = "Email filter (exact match or use 'contains:' prefix for partial match)"),
                    @Parameter(name = "role", description = "Role filter (exact match)"),
                    @Parameter(name = "createdAfter", description = "Filter users created after this date (ISO 8601 format)"),
                    @Parameter(name = "createdBefore", description = "Filter users created before this date (ISO 8601 format)")
            }
    )
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Users retrieved successfully"),
            @ApiResponse(responseCode = "400", description = "Invalid request parameters"),
            @ApiResponse(responseCode = "403", description = "Access denied - Admin role required")
    })
    public ResponseEntity<Page<UserDTO>> getAllUsers(
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size,
            @RequestParam(defaultValue = "id") String sortBy,
            @RequestParam(defaultValue = "asc") String sortDir,
            @RequestParam(required = false) @Size(max = 100) String username,
            @RequestParam(required = false) @Size(max = 264) String email,
            @RequestParam(required = false) @Size(max = 50) String role,
            @RequestParam(required = false) String createdAfter,
            @RequestParam(required = false) String createdBefore) {

        if (createdAfter != null && !isValidISODate(createdAfter)) {
            throw new IllegalArgumentException("createdAfter must be in ISO 8601 format");
        }
        if (createdBefore != null && !isValidISODate(createdBefore)) {
            throw new IllegalArgumentException("createdBefore must be in ISO 8601 format");
        }

        String safeSortBy = resolveAllowedSortField(sortBy);
        Sort sort = Sort.by(sortDir.equalsIgnoreCase("desc") ? Sort.Direction.DESC : Sort.Direction.ASC, safeSortBy);
        Pageable pageable = PageRequest.of(page, Math.min(Math.max(size, 1), 100), sort);

        List<U> users = userService.getAllUsers(pageable, username, email, role, createdAfter, createdBefore);
        List<UserDTO> userDTOs = users.stream().map(UserDTOMapper::toDTO).toList();
        Page<UserDTO> pagedUserDTOs = new PageImpl<>(userDTOs, pageable, userDTOs.size());
        return ResponseEntity.ok(pagedUserDTOs);
    }

    /**
     * Search users response entity.
     *
     * @param query   the query
     * @param page    the page
     * @param size    the size
     * @param sortBy  the sort by
     * @param sortDir the sort dir
     * @return the response entity
     */
    @GetMapping("/search")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(
            summary = "Search users",
            description = "Search users by username or email",
            security = @SecurityRequirement(name = "CookieAuth")
    )
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Search completed successfully"),
            @ApiResponse(responseCode = "400", description = "Invalid search parameters"),
            @ApiResponse(responseCode = "403", description = "Access denied - Admin role required")
    })
    public ResponseEntity<Page<UserDTO>> searchUsers(
            @RequestParam @NotBlank @Size(max = 255) String query,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size,
            @RequestParam(defaultValue = "id") String sortBy,
            @RequestParam(defaultValue = "asc") String sortDir) {

        String safeSortBy = resolveAllowedSortField(sortBy);
        Sort sort = Sort.by(sortDir.equalsIgnoreCase("desc") ? Sort.Direction.DESC : Sort.Direction.ASC, safeSortBy);
        Pageable pageable = PageRequest.of(page, Math.min(Math.max(size, 1), 100), sort);

        List<U> users = userService.searchUsers(query, pageable);
        List<UserDTO> userDTOs = users.stream()
                .map(UserDTOMapper::toDTO).toList();

        Page<UserDTO> pagedUserDTOs = new PageImpl<>(userDTOs, pageable, userDTOs.size());

        return ResponseEntity.ok(pagedUserDTOs);
    }

    private String resolveAllowedSortField(String sortBy) {
        if (sortBy == null || sortBy.isBlank()) {
            return "id";
        }
        String mapped = ALLOWED_SORT_FIELDS.get(sortBy.trim().toLowerCase(Locale.ROOT));
        if (mapped == null) {
            throw new IllegalArgumentException("Invalid sort field. Allowed values: id, username, email, createdAt, updatedAt");
        }
        return mapped;
    }

    private boolean isValidISODate(String date) {
        try {
            java.time.Instant.parse(date);
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}