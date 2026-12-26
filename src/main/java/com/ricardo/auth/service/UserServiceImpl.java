package com.ricardo.auth.service;

import com.ricardo.auth.core.RefreshTokenService;
import com.ricardo.auth.core.Role;
import com.ricardo.auth.core.UserService;
import com.ricardo.auth.domain.domainevents.UserCreatedEvent;
import com.ricardo.auth.domain.domainevents.UserDeletedEvent;
import com.ricardo.auth.domain.domainevents.UserUpdatedEvent;
import com.ricardo.auth.domain.exceptions.DuplicateResourceException;
import com.ricardo.auth.domain.exceptions.ResourceNotFoundException;
import com.ricardo.auth.domain.user.AuthUser;
import com.ricardo.auth.helper.CacheHelper;
import com.ricardo.auth.helper.LogSanitizer;
import com.ricardo.auth.repository.PasswordResetToken.PasswordResetTokenRepository;
import com.ricardo.auth.repository.user.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.cache.annotation.Caching;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * The type User service.
 * Bean Creation is handled in the {@link com.ricardo.auth.autoconfig.AuthAutoConfiguration}
 *
 * @param <U>  the type parameter
 * @param <R>  the type parameter
 * @param <ID> the type parameter
 */
public class UserServiceImpl<U extends AuthUser<ID, R>, R extends Role, ID> implements UserService<U, R, ID> {

    private static final Logger log = LoggerFactory.getLogger(UserServiceImpl.class);
    private static final long USER_EXISTS_MIN_PROCESSING_MS = 25L;
    // Valid 60-char BCrypt hash used for constant-time dummy password verification when user is absent
    private static final String DUMMY_BCRYPT_HASH =
            "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";

    private final UserRepository<U, R, ID> userRepository;
    private final EventPublisher eventPublisher;
    private final CacheHelper<U, R, ID> cacheHelper;

    private ObjectProvider<RefreshTokenService<?, ?, ?>> refreshTokenServiceProvider;
    private RefreshTokenService<?, ?, ?> directRefreshTokenService;
    private ObjectProvider<PasswordResetTokenRepository> passwordResetTokenRepositoryProvider;
    private PasswordResetTokenRepository directPasswordResetTokenRepository;

    /**
     * Instantiates a new User service.
     *
     * @param userRepository the user repository
     * @param eventPublisher the event publisher
     * @param cacheHelper    the cache manager
     */
    public UserServiceImpl(UserRepository<U, R, ID> userRepository,
                           EventPublisher eventPublisher,
                           CacheHelper<U, R, ID> cacheHelper) {
        this.userRepository = userRepository;
        this.eventPublisher = eventPublisher;
        this.cacheHelper = cacheHelper;
    }

    @Autowired(required = false)
    public void setRefreshTokenServiceProvider(ObjectProvider<RefreshTokenService<?, ?, ?>> provider) {
        this.refreshTokenServiceProvider = provider;
    }

    public void setRefreshTokenService(RefreshTokenService<?, ?, ?> refreshTokenService) {
        this.directRefreshTokenService = refreshTokenService;
    }

    @Autowired(required = false)
    public void setPasswordResetTokenRepositoryProvider(ObjectProvider<PasswordResetTokenRepository> provider) {
        this.passwordResetTokenRepositoryProvider = provider;
    }

    public void setPasswordResetTokenRepository(PasswordResetTokenRepository passwordResetTokenRepository) {
        this.directPasswordResetTokenRepository = passwordResetTokenRepository;
    }

    @Override
    @Transactional
    @Caching(evict = {
            @CacheEvict(value = "userByEmail", allEntries = true),
            @CacheEvict(value = "userByUsername", allEntries = true),
            @CacheEvict(value = "userById", allEntries = true),
            @CacheEvict(value = "userExists", allEntries = true),
            @CacheEvict(value = "users", allEntries = true),
            @CacheEvict(value = "allUsersList", allEntries = true),
            @CacheEvict(value = "adminCount", allEntries = true),
            @CacheEvict(value = "userHasRoleCache", allEntries = true),
            @CacheEvict(value = "userRoleSetCache", allEntries = true),
            @CacheEvict(value = "userRolesResponseCache", allEntries = true),
            @CacheEvict(value = "getUserRolesCache", allEntries = true)
    })
    public void deleteAllUsers() {
        long startTime = System.currentTimeMillis();
        String operation = "deleteAllUsers";
        log.debug("Starting operation: {}", operation);
        try {
            userRepository.deleteAll();
            log.debug("Operation: {} completed successfully in {}ms", operation, System.currentTimeMillis() - startTime);
        } catch (Exception e) {
            log.error("Operation: {} failed after {}ms. Error: {}", operation, System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        }
    }

    @Override
    @Cacheable(value = "userById", key = "#id", condition = "#id != null")
    public U getUserById(ID id) {
        if (id == null) {
            throw new IllegalArgumentException("Id cannot be null");
        }
        long startTime = System.currentTimeMillis();
        String operation = "getUserById";
        log.debug("Starting operation: {} for id: {}", operation, LogSanitizer.sanitizeId(id));
        try {
            U user = userRepository.findById(id)
                    .orElseThrow(() -> new ResourceNotFoundException("User not found"));
            log.debug("Operation: {} for id: {} completed successfully in {}ms", operation, LogSanitizer.sanitizeId(id), System.currentTimeMillis() - startTime);
            return user;
        } catch (Exception e) {
            log.error("Operation: {} for id: {} failed after {}ms. Error: {}", operation, LogSanitizer.sanitizeId(id), System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        }
    }

    @Override
    @Transactional
    @Caching(evict = {
            @CacheEvict(value = "userByEmail", key = "#user.email", condition = "#user != null && #user.email != null"),
            @CacheEvict(value = "userByUsername", key = "#user.username", condition = "#user != null && #user.username != null"),
            @CacheEvict(value = "userExists", key = "#user.email", condition = "#user != null && #user.email != null"),
            @CacheEvict(value = "users", allEntries = true),
            @CacheEvict(value = "allUsersList", allEntries = true),
            @CacheEvict(value = "adminCount", allEntries = true)
    })
    public U createUser(U user) {
        if (user == null) {
            throw new IllegalArgumentException("User cannot be null");
        }
        long startTime = System.currentTimeMillis();
        String operation = "createUser";
        String email = normalizeEmail(user.getEmail());
        String username = normalizeUsername(user.getUsername());
        log.debug("Starting operation: {}", operation);
        try {
            if (userRepository.existsByEmail(email) || userRepository.existsByUsername(username)) {
                log.warn("Operation: {} failed due to duplicate account credentials", operation);
                throw new DuplicateResourceException("An account with these credentials already exists");
            }

            U savedUser = userRepository.saveUser(user);
            cacheHelper.evictUserCache(savedUser);

            // Publish domain event only after persistence succeeds
            eventPublisher.publishEvent(new UserCreatedEvent(
                    LogSanitizer.sanitize(savedUser.getUsername()),
                    LogSanitizer.sanitize(savedUser.getEmail()),
                    savedUser.getRoles()
            ));
            log.debug("Operation: {} completed successfully in {}ms", operation, System.currentTimeMillis() - startTime);
            return savedUser;
        } catch (Exception e) {
            log.error("Operation: {} failed after {}ms. Error: {}", operation, System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        }
    }

    @Override
    @Transactional
    public U updateEmailAndUsername(ID id, String email, String username) {
        long startTime = System.currentTimeMillis();
        String operation = "updateEmailAndUsername";
        log.debug("Starting operation: {} for id: {}", operation, LogSanitizer.sanitizeId(id));
        try {
            U user = getUserById(id);
            String oldEmail = user.getEmail();
            String oldUsername = user.getUsername();
            String normalizedEmail = normalizeEmail(email);
            String normalizedUsername = normalizeUsername(username);

            boolean emailChanged = oldEmail == null || !oldEmail.equalsIgnoreCase(normalizedEmail);
            boolean usernameChanged = oldUsername == null || !oldUsername.equalsIgnoreCase(normalizedUsername);

            if (emailChanged && userRepository.existsByEmail(normalizedEmail)) {
                log.warn("Operation: {} failed for id: {}. Duplicate email.", operation, LogSanitizer.sanitizeId(id));
                throw new DuplicateResourceException("Email is already in use");
            }

            if (usernameChanged && userRepository.existsByUsername(normalizedUsername)) {
                log.warn("Operation: {} failed for id: {}. Duplicate username.", operation, LogSanitizer.sanitizeId(id));
                throw new DuplicateResourceException("Username is already in use");
            }

            // Evict cache entries keyed by old email/username before mutation
            cacheHelper.evictUserCache(user);

            if (emailChanged && oldEmail != null) {
                revokeTokensForEmail(oldEmail);
                invalidatePasswordResetTokensForEmail(oldEmail);
            }

            user.setUsername(normalizedUsername);
            user.setEmail(normalizedEmail);

            U updatedUser = userRepository.saveUser(user);
            cacheHelper.evictUserCache(updatedUser);

            // Publish domain event after persistence with correct (email, username) parameter order
            eventPublisher.publishEvent(new UserUpdatedEvent(
                    LogSanitizer.sanitize(updatedUser.getEmail()),
                    LogSanitizer.sanitize(updatedUser.getUsername())
            ));
            log.debug("Operation: {} for id: {} completed successfully in {}ms", operation, LogSanitizer.sanitizeId(id), System.currentTimeMillis() - startTime);
            return updatedUser;
        } catch (Exception e) {
            log.error("Operation: {} for id: {} failed after {}ms. Error: {}", operation, LogSanitizer.sanitizeId(id), System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        }
    }

    /**
     * Update the User's information, takes the user Id as the ID, and a User instance with the updated information.
     * IT DOES NOT UPDATE PASSWORD HERE, use `updatePassword` method for that.
     *
     * @param id   the id
     * @param user the user
     * @return the updated user
     */
    @Override
    @Transactional
    public U updateUser(ID id, U user) {
        if (id == null) {
            throw new IllegalArgumentException("Id cannot be null");
        }
        if (user == null) {
            throw new IllegalArgumentException("User cannot be null");
        }
        long startTime = System.currentTimeMillis();
        String operation = "updateUser";
        log.debug("Starting operation: {} for id: {}", operation, LogSanitizer.sanitizeId(id));
        try {
            U existingUser = getUserById(id);
            String oldEmail = existingUser.getEmail();
            String oldUsername = existingUser.getUsername();
            String newEmail = normalizeEmail(user.getEmail());
            String newUsername = normalizeUsername(user.getUsername());

            boolean emailChanged = oldEmail == null || !oldEmail.equalsIgnoreCase(newEmail);
            boolean usernameChanged = oldUsername == null || !oldUsername.equalsIgnoreCase(newUsername);

            if (emailChanged && userRepository.existsByEmail(newEmail)) {
                log.warn("Operation: {} failed for id: {}. Duplicate email.", operation, LogSanitizer.sanitizeId(id));
                throw new DuplicateResourceException("Email is already in use");
            }

            if (usernameChanged && userRepository.existsByUsername(newUsername)) {
                log.warn("Operation: {} failed for id: {}. Duplicate username.", operation, LogSanitizer.sanitizeId(id));
                throw new DuplicateResourceException("Username is already in use");
            }

            // Evict cache entries keyed by old email/username before mutation
            cacheHelper.evictUserCache(existingUser);

            if (emailChanged && oldEmail != null) {
                revokeTokensForEmail(oldEmail);
                invalidatePasswordResetTokensForEmail(oldEmail);
            }

            existingUser.setUsername(newUsername);
            existingUser.setEmail(newEmail);
            existingUser.setRoles(user.getRoles());

            U savedUser = userRepository.saveUser(existingUser);
            cacheHelper.evictUserCache(savedUser);

            // Publish domain event after persistence with correct (email, username) parameter order
            eventPublisher.publishEvent(new UserUpdatedEvent(
                    LogSanitizer.sanitize(savedUser.getEmail()),
                    LogSanitizer.sanitize(savedUser.getUsername())
            ));
            log.debug("Operation: {} for id: {} completed successfully in {}ms", operation, LogSanitizer.sanitizeId(id), System.currentTimeMillis() - startTime);
            return savedUser;
        } catch (Exception e) {
            log.error("Operation: {} for id: {} failed after {}ms. Error: {}", operation, LogSanitizer.sanitizeId(id), System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        }
    }

    @Override
    @Transactional
    public U updatePassword(ID id, String encodedPassword) {
        if (id == null) {
            throw new IllegalArgumentException("Id cannot be null");
        }
        long startTime = System.currentTimeMillis();
        String operation = "updatePassword";
        log.debug("Starting operation: {} for id: {}", operation, LogSanitizer.sanitizeId(id));
        try {
            U user = getUserById(id);
            user.setPassword(encodedPassword);
            U savedUser = userRepository.saveUser(user);
            cacheHelper.evictUserCache(savedUser);
            log.debug("Operation: {} for id: {} completed successfully in {}ms", operation, LogSanitizer.sanitizeId(id), System.currentTimeMillis() - startTime);
            return savedUser;
        } catch (Exception e) {
            log.error("Operation: {} for id: {} failed after {}ms. Error: {}", operation, LogSanitizer.sanitizeId(id), System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        }
    }

    @Override
    @Cacheable(value = "userExists", key = "#email.trim().toLowerCase()", condition = "#email != null && !#email.isBlank()")
    public boolean userExists(String email) {
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("Email cannot be null or blank");
        }
        String normalizedEmail = normalizeEmail(email);
        long startTime = System.currentTimeMillis();
        String operation = "userExists";
        log.debug("Starting operation: {}", operation);
        try {
            boolean exists = userRepository.existsByEmail(normalizedEmail);
            log.debug("Operation: {} completed successfully in {}ms", operation, System.currentTimeMillis() - startTime);
            return exists;
        } catch (Exception e) {
            log.error("Operation: {} failed after {}ms. Error: {}", operation, System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        } finally {
            ensureMinimumProcessingTime(startTime, USER_EXISTS_MIN_PROCESSING_MS);
        }
    }

    @Override
    @Transactional
    public void deleteUser(ID id) {
        if (id == null) {
            throw new IllegalArgumentException("Id cannot be null");
        }
        long startTime = System.currentTimeMillis();
        String operation = "deleteUser";
        log.debug("Starting operation: {} for id: {}", operation, LogSanitizer.sanitizeId(id));
        try {
            if (!userRepository.existsById(id)) {
                log.warn("Operation: {} failed for id: {}. User not found.", operation, LogSanitizer.sanitizeId(id));
                throw new ResourceNotFoundException("User not found");
            }
            U user = getUserById(id);
            enforceNotLastAdmin(user);

            revokeTokensForEmail(user.getEmail());
            invalidatePasswordResetTokensForEmail(user.getEmail());

            userRepository.deleteById(id);
            cacheHelper.evictUserCache(user);

            eventPublisher.publishEvent(new UserDeletedEvent(
                    LogSanitizer.sanitize(user.getUsername()),
                    LogSanitizer.sanitize(user.getEmail())
            ));
            log.debug("Operation: {} for id: {} completed successfully in {}ms", operation, LogSanitizer.sanitizeId(id), System.currentTimeMillis() - startTime);
        } catch (Exception e) {
            log.error("Operation: {} for id: {} failed after {}ms. Error: {}", operation, LogSanitizer.sanitizeId(id), System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        }
    }

    @Override
    @Transactional
    public void deleteUserByUsername(String username) {
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username cannot be null or blank");
        }
        String normalizedUsername = normalizeUsername(username);
        U user = userRepository.findByUsername(normalizedUsername)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        enforceNotLastAdmin(user);

        revokeTokensForEmail(user.getEmail());
        invalidatePasswordResetTokensForEmail(user.getEmail());

        userRepository.delete(user);
        cacheHelper.evictUserCache(user);

        eventPublisher.publishEvent(new UserDeletedEvent(
                LogSanitizer.sanitize(user.getUsername()),
                LogSanitizer.sanitize(user.getEmail())
        ));
    }

    @Override
    @Cacheable(value = "userByEmail", key = "#email.trim().toLowerCase()", condition = "#email != null && !#email.isBlank()")
    public U getUserByEmail(String email) {
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("Email cannot be null or blank");
        }
        String normalizedEmail = normalizeEmail(email);
        long startTime = System.currentTimeMillis();
        String operation = "getUserByEmail";
        log.debug("Starting operation: {}", operation);
        try {
            U user = userRepository.findByEmail(normalizedEmail)
                    .orElseThrow(() -> new ResourceNotFoundException("User not found"));

            log.debug("Operation: {} completed successfully in {}ms", operation, System.currentTimeMillis() - startTime);
            return user;
        } catch (Exception e) {
            log.error("Operation: {} failed after {}ms. Error: {}", operation, System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        }
    }

    private void ensureMinimumProcessingTime(long startTime, long minimumMs) {
        long elapsed = System.currentTimeMillis() - startTime;
        if (elapsed >= minimumMs) {
            return;
        }

        try {
            Thread.sleep(minimumMs - elapsed);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @Override
    @Cacheable(value = "users", key = "{#pageable.pageNumber, #pageable.pageSize, #pageable.sort.toString(), #username, #email, #role, #createdAfter, #createdBefore}")
    public List<U> getAllUsers(Pageable pageable, String username, String email,
                               String role, String createdAfter, String createdBefore) {
        long startTime = System.currentTimeMillis();
        String operation = "getAllUsers";
        log.debug("Starting operation: {}", operation);
        try {
            Instant after = createdAfter != null ? Instant.parse(createdAfter) : null;
            Instant before = createdBefore != null ? Instant.parse(createdBefore) : null;
            List<String> roles = role != null ? List.of(role) : null;

            Page<U> users = userRepository.findAllWithFilters(
                    username,
                    email,
                    roles,
                    after,
                    before,
                    pageable
            );
            log.debug("Operation: {} completed successfully in {}ms", operation, System.currentTimeMillis() - startTime);
            return users.getContent();
        } catch (Exception e) {
            log.error("Operation: {} failed after {}ms. Error: {}", operation, System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        }
    }

    @Override
    @Cacheable(value = "allUsersList", key = "{#query, #pageable.pageSize, #pageable.pageNumber, #pageable.sort.toString()}")
    public List<U> searchUsers(String query, Pageable pageable) {
        long startTime = System.currentTimeMillis();
        String operation = "searchUsers";
        log.debug("Starting operation: {}", operation);
        try {
            Page<U> users = userRepository.searchByQuery(LogSanitizer.sanitize(query), pageable);
            log.debug("Operation: {} completed successfully in {}ms", operation, System.currentTimeMillis() - startTime);
            return users.getContent();
        } catch (Exception e) {
            log.error("Operation: {} failed after {}ms. Error: {}", operation, System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        }
    }

    @Override
    public Optional<U> authenticate(String email, String rawPassword, PasswordEncoder encoder) {
        long startTime = System.currentTimeMillis();
        String operation = "authenticate";
        log.debug("Starting operation: {}", operation);
        try {
            if (email == null || email.isBlank() || rawPassword == null) {
                encoder.matches(rawPassword != null ? rawPassword : "", DUMMY_BCRYPT_HASH);
                return Optional.empty();
            }
            String normalizedEmail = normalizeEmail(email);
            Optional<U> userOpt = userRepository.findByEmail(normalizedEmail);
            if (userOpt.isEmpty()) {
                // Constant-time mitigation: run dummy password check when user does not exist
                encoder.matches(rawPassword, DUMMY_BCRYPT_HASH);
                return Optional.empty();
            }
            Optional<U> authenticated = userOpt.filter(user -> encoder.matches(rawPassword, user.getPassword()));
            log.debug("Operation: {} completed in {}ms. Authenticated: {}", operation, System.currentTimeMillis() - startTime, authenticated.isPresent());
            return authenticated;
        } catch (Exception e) {
            log.error("Operation: {} failed after {}ms. Error: {}", operation, System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        }
    }

    @Override
    @Cacheable(value = "userByUsername", key = "#username.trim().toLowerCase()", condition = "#username != null && !#username.isBlank()")
    public U getUserByUserName(String username) {
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username cannot be null or blank");
        }
        String normalizedUsername = normalizeUsername(username);
        long startTime = System.currentTimeMillis();
        String operation = "getUserByUserName";
        log.debug("Starting operation: {} for username: {}", operation, LogSanitizer.sanitize(normalizedUsername));
        try {
            U user = userRepository.findByUsername(normalizedUsername)
                    .orElseThrow(() -> new ResourceNotFoundException("User not found"));
            log.debug("Operation: {} for username: {} completed successfully in {}ms", operation, LogSanitizer.sanitize(normalizedUsername), System.currentTimeMillis() - startTime);
            return user;
        } catch (Exception e) {
            log.error("Operation: {} for username: {} failed after {}ms. Error: {}", operation, LogSanitizer.sanitize(normalizedUsername), System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        }
    }

    @Override
    @Cacheable(value = "adminCount")
    public int countAdmins() {
        long startTime = System.currentTimeMillis();
        String operation = "countAdmins";
        log.debug("Starting operation: {}", operation);
        try {
            int count = userRepository.countUsersByRole("ADMIN");
            log.debug("Operation: {} completed successfully in {}ms", operation, System.currentTimeMillis() - startTime);
            return count;
        } catch (Exception e) {
            log.error("Operation: {} failed after {}ms. Error: {}", operation, System.currentTimeMillis() - startTime, LogSanitizer.sanitize(e.getMessage()));
            throw e;
        }
    }

    private void enforceNotLastAdmin(U user) {
        if (hasAdminRole(user) && userRepository.countUsersByRole("ADMIN") <= 1) {
            throw new SecurityException("Cannot delete the last admin user");
        }
    }

    private boolean hasAdminRole(U user) {
        if (user == null || user.getRoles() == null) {
            return false;
        }
        return user.getRoles().stream().anyMatch(role ->
                role != null && (
                        "ADMIN".equalsIgnoreCase(role.toString())
                                || "ROLE_ADMIN".equalsIgnoreCase(role.getAuthority())
                )
        );
    }

    private void revokeTokensForEmail(String email) {
        if (email == null || email.isBlank()) {
            return;
        }
        RefreshTokenService<?, ?, ?> service = directRefreshTokenService != null
                ? directRefreshTokenService
                : (refreshTokenServiceProvider != null ? refreshTokenServiceProvider.getIfAvailable() : null);
        if (service != null) {
            service.revokeAllTokensByEmail(email);
        }
    }

    private void invalidatePasswordResetTokensForEmail(String email) {
        if (email == null || email.isBlank()) {
            return;
        }
        PasswordResetTokenRepository repo = directPasswordResetTokenRepository != null
                ? directPasswordResetTokenRepository
                : (passwordResetTokenRepositoryProvider != null ? passwordResetTokenRepositoryProvider.getIfAvailable() : null);
        if (repo != null) {
            repo.invalidateTokensForUser(normalizeEmail(email), Instant.now());
        }
    }

    private static String normalizeEmail(String email) {
        return email == null ? null : email.trim().toLowerCase(Locale.ROOT);
    }

    private static String normalizeUsername(String username) {
        return username == null ? null : username.trim().toLowerCase(Locale.ROOT);
    }
}


