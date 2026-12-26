package com.ricardo.auth.repository.user;

import com.ricardo.auth.core.Role;
import com.ricardo.auth.domain.user.AuthUser;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.NoRepositoryBean;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * JPA repository for User entities.
 * This provides the concrete implementation of UserRepository for User entities.
 *
 * @param <U>  the type parameter
 * @param <R>  the type parameter
 * @param <ID> the type parameter
 */
@NoRepositoryBean
public interface UserJpaRepository<U extends AuthUser<ID, R>, R extends Role, ID> extends UserRepository<U, R, ID>, JpaRepository<U, ID> {

    /**
     * Find by email email optional.
     *
     * @param email the email
     * @return the optional
     */
    @Query("SELECT u FROM #{#entityName} u LEFT JOIN FETCH u.roles WHERE u.email.email = :email")
    Optional<U> findByEmail_Email(String email);

    /**
     * Find by username username optional.
     *
     * @param username the username
     * @return the optional
     */
    @Query("SELECT u FROM #{#entityName} u LEFT JOIN FETCH u.roles WHERE u.username.username = :username")
    Optional<U> findByUsername_Username(String username);

    /**
     * Exists by email email boolean.
     *
     * @param email the email
     * @return the boolean
     */
    boolean existsByEmail_Email(String email);

    /**
     * Exists by username username boolean.
     *
     * @param username the username
     * @return the boolean
     */
    boolean existsByUsername_Username(String username);

    @Override
    default Optional<U> findByUsername(String username) {
        return findByUsernameWithRoles(username);
    }

    @Override
    default Optional<U> findByEmail(String email) {
        return findByEmailWithRoles(email);
    }


    @Override
    default boolean existsByEmail(String email) {
        return existsByEmail_Email(email);
    }

    @Override
    default boolean existsByUsername(String username) {
        return existsByUsername_Username(username);
    }

    @Override
    default <S extends U> S saveUser(S entity) {
        return save(entity);
    }

    @Override
    default int countUsers() {
        return Math.toIntExact(count());
    }


    /**
     * Count by roles long.
     *
     * @param roleName the role name
     * @return the long
     */
    long countByRoles(String roleName);

    /**
     * Count by roles ignore case long.
     *
     * @param roleName the role name
     * @return the long
     */
    @org.springframework.data.jpa.repository.Query(
            "select count(u) from #{#entityName} u join u.roles r where lower(cast(r as string)) = lower(:roleName)"
    )
    long countByRolesIgnoreCase(@org.springframework.data.repository.query.Param("roleName") String roleName);

    default int countUsersByRole(String role) {
        if (role == null || role.isBlank()) {
            return 0;
        }
        return (int) countByRolesIgnoreCase(role.trim());
    }

    @Override
    default Page<U> findAllWithFilters(
            String username,
            String email,
            List<String> roleList,
            Instant createdAfter,
            Instant createdBefore,
            Pageable pageable) {
        String usernameExact = null;
        String usernamePattern = null;
        if (username != null && !username.trim().isEmpty()) {
            String trimmed = username.trim();
            if (trimmed.startsWith("contains:")) {
                usernamePattern = "%" + escapeLike(trimmed.substring(9).toLowerCase(Locale.ROOT)) + "%";
            } else {
                usernameExact = trimmed.toLowerCase(Locale.ROOT);
            }
        }

        String emailExact = null;
        String emailPattern = null;
        if (email != null && !email.trim().isEmpty()) {
            String trimmed = email.trim();
            if (trimmed.startsWith("contains:")) {
                emailPattern = "%" + escapeLike(trimmed.substring(9).toLowerCase(Locale.ROOT)) + "%";
            } else {
                emailExact = trimmed.toLowerCase(Locale.ROOT);
            }
        }

        List<String> normalizedRoles = (roleList == null || roleList.isEmpty())
                ? null
                : roleList.stream()
                .filter(r -> r != null && !r.trim().isEmpty())
                .map(r -> r.trim().toLowerCase(Locale.ROOT))
                .toList();
        if (normalizedRoles != null && normalizedRoles.isEmpty()) {
            normalizedRoles = null;
        }

        return findAllWithFiltersInternal(
                usernameExact,
                usernamePattern,
                emailExact,
                emailPattern,
                normalizedRoles,
                createdAfter,
                createdBefore,
                pageable
        );
    }

    @Query("SELECT DISTINCT u FROM #{#entityName} u LEFT JOIN u.roles r WHERE " +
            "(:usernameExact IS NULL OR LOWER(u.username.username) = :usernameExact) AND " +
            "(:usernamePattern IS NULL OR LOWER(u.username.username) LIKE :usernamePattern ESCAPE '\\') AND " +
            "(:emailExact IS NULL OR LOWER(u.email.email) = :emailExact) AND " +
            "(:emailPattern IS NULL OR LOWER(u.email.email) LIKE :emailPattern ESCAPE '\\') AND " +
            "(:roleList IS NULL OR EXISTS (SELECT 1 FROM #{#entityName} u2 JOIN u2.roles r2 WHERE u2.id = u.id AND LOWER(CAST(r2 AS string)) IN :roleList)) AND " +
            "(:createdAfter IS NULL OR u.createdAt >= :createdAfter) AND " +
            "(:createdBefore IS NULL OR u.createdAt <= :createdBefore)")
    Page<U> findAllWithFiltersInternal(
            @Param("usernameExact") String usernameExact,
            @Param("usernamePattern") String usernamePattern,
            @Param("emailExact") String emailExact,
            @Param("emailPattern") String emailPattern,
            @Param("roleList") List<String> roleList,
            @Param("createdAfter") Instant createdAfter,
            @Param("createdBefore") Instant createdBefore,
            Pageable pageable);

    @Override
    default Page<U> searchByQuery(String query, Pageable pageable) {
        String safe = query == null ? "" : escapeLike(query.trim().toLowerCase(Locale.ROOT));
        return searchByQueryInternal("%" + safe + "%", pageable);
    }

    @Query("SELECT u FROM #{#entityName} u WHERE " +
            "LOWER(u.username.username) LIKE :pattern ESCAPE '\\' OR LOWER(u.email.email) LIKE :pattern ESCAPE '\\'")
    Page<U> searchByQueryInternal(@Param("pattern") String pattern, Pageable pageable);

    private static String escapeLike(String value) {
        return value
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_");
    }


    /**
     * Find by username with roles optional.
     *
     * @param username the username
     * @return the optional
     */
    @Query("SELECT u FROM #{#entityName} u LEFT JOIN FETCH u.roles WHERE u.username.username = :username")
    Optional<U> findByUsernameWithRoles(@Param("username") String username);


    /**
     * Find by email with roles optional.
     *
     * @param email the email
     * @return the optional
     */
    @Query("SELECT u FROM #{#entityName} u LEFT JOIN FETCH u.roles WHERE u.email.email = :email")
    Optional<U> findByEmailWithRoles(@Param("email") String email);

}