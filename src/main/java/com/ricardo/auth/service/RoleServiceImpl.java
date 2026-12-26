package com.ricardo.auth.service;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.core.Publisher;
import com.ricardo.auth.core.Role;
import com.ricardo.auth.core.RoleService;
import com.ricardo.auth.core.UserService;
import com.ricardo.auth.domain.domainevents.UserRoleAddedEvent;
import com.ricardo.auth.domain.domainevents.UserRoleRemovedEvent;
import com.ricardo.auth.domain.user.AuthUser;
import com.ricardo.auth.dto.UserRolesResponse;
import com.ricardo.auth.helper.CacheHelper;
import com.ricardo.auth.helper.IdConverter;
import com.ricardo.auth.helper.LogSanitizer;
import com.ricardo.auth.helper.RoleMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Implementation of RoleService that provides secure role management.
 * Follows OWASP security guidelines and your decoupled architecture.
 *
 * @param <U>  the type parameter
 * @param <R>  the type parameter
 * @param <ID> the type parameter
 * @since 3.1.0
 */
@Service
@Slf4j
public class RoleServiceImpl<U extends AuthUser<ID, R>, R extends Role, ID> implements RoleService<U, R, ID> {

    private final UserService<U, R, ID> userService;
    private final RoleMapper<R> roleMapper;
    private final AuthProperties authProperties;
    private final Publisher eventPublisher;
    private final IdConverter<ID> idConverter;
    private final CacheHelper<U, R, ID> cacheHelper;

    /**
     * Instantiates a new Role service.
     *
     * @param userService    the user service
     * @param roleMapper     the role mapper
     * @param authProperties the auth properties
     * @param eventPublisher the event publisher
     * @param idConverter    the id converter
     * @param cacheHelper    the cache helper
     */
    public RoleServiceImpl(UserService<U, R, ID> userService,
                           RoleMapper<R> roleMapper,
                           AuthProperties authProperties,
                           Publisher eventPublisher, IdConverter<ID> idConverter, CacheHelper<U, R, ID> cacheHelper) {
        this.userService = userService;
        this.roleMapper = roleMapper;
        this.authProperties = authProperties;
        this.eventPublisher = eventPublisher;
        this.idConverter = idConverter;
        this.cacheHelper = cacheHelper;
    }

    @Override
    @Transactional
    @PreAuthorize("hasRole('ADMIN')")
    public void addRoleToUser(ID userId, String roleName, String reason) {
        validateBasicInputs(userId, roleName);

        U user = userService.getUserById(userId);
        enforceSelfModificationPolicy(user);

        try {
            R role = roleMapper.mapRole(roleName.trim().toUpperCase(Locale.ROOT));

            if (role == null) {
                log.warn("Invalid role name provided");
                throw new IllegalArgumentException("Invalid role: " + LogSanitizer.sanitize(roleName));
            }

            if (user.getRoles().contains(role)) {
                log.warn("User {} already has role {}", LogSanitizer.sanitize(user.getUsername()), role);
                return;
            }

            user.addRole(role);
            userService.updateUser(userId, user);

            this.cacheHelper.evictUserCache(user);

            log.info("Role '{}' added to user '{}' by actor '{}' (reason: {})",
                    role,
                    LogSanitizer.sanitize(user.getUsername()),
                    LogSanitizer.sanitize(getCurrentActor()),
                    LogSanitizer.sanitize(reason));

            if (authProperties.getRoleManagement().isEnableRoleEvents()) {
                eventPublisher.publishEvent(new UserRoleAddedEvent(
                        LogSanitizer.sanitize(user.getUsername()),
                        LogSanitizer.sanitize(user.getEmail()),
                        role
                ));
            }

        } catch (RoleMapper.RoleMappingException e) {
            log.warn("Invalid role name provided: {}", LogSanitizer.sanitize(roleName), e);
            throw new IllegalArgumentException("Invalid role: " + LogSanitizer.sanitize(roleName), e);
        }
    }

    @Override
    @Transactional
    @PreAuthorize("hasRole('ADMIN')")
    public void removeRoleFromUser(ID userId, String roleName, String reason) {
        validateBasicInputs(userId, roleName);

        U user = userService.getUserById(userId);
        enforceSelfModificationPolicy(user);

        try {
            R role = roleMapper.mapRole(roleName.trim().toUpperCase(Locale.ROOT));

            if (role == null) {
                throw new IllegalArgumentException("Invalid role: " + LogSanitizer.sanitize(roleName));
            }

            if (!user.getRoles().contains(role)) {
                log.warn("User {} does not have requested role {}", LogSanitizer.sanitize(user.getUsername()), role);
                return;
            }

            if (isLastAdminRole(user, role)) {
                throw new SecurityException("Cannot remove the last admin role");
            }

            user.removeRole(role);
            userService.updateUser(userId, user);

            this.cacheHelper.evictUserCache(user);

            log.info("Role '{}' removed from user '{}' by actor '{}' (reason: {})",
                    role,
                    LogSanitizer.sanitize(user.getUsername()),
                    LogSanitizer.sanitize(getCurrentActor()),
                    LogSanitizer.sanitize(reason));

            if (authProperties.getRoleManagement().isEnableRoleEvents()) {
                eventPublisher.publishEvent(new UserRoleRemovedEvent(
                        LogSanitizer.sanitize(user.getUsername()),
                        LogSanitizer.sanitize(user.getEmail()),
                        role
                ));
            }

        } catch (RoleMapper.RoleMappingException e) {
            log.warn("Invalid role name provided: {}", LogSanitizer.sanitize(roleName), e);
            throw new IllegalArgumentException("Invalid role: " + LogSanitizer.sanitize(roleName), e);
        }
    }

    @Override
    @Cacheable(value = "userHasRoleCache", key = "#userId + '::' + (#roleName != null ? #roleName.trim().toUpperCase() : '')", condition = "#userId != null && #roleName != null")
    public boolean userHasRole(ID userId, String roleName) {
        if (userId == null) {
            throw new IllegalArgumentException("User ID cannot be null");
        }
        if (roleName == null || roleName.trim().isEmpty()) {
            throw new IllegalArgumentException("Role name cannot be null or empty");
        }
        try {
            U user = userService.getUserById(userId);
            R role = roleMapper.mapRole(roleName.trim().toUpperCase(Locale.ROOT));
            return user.getRoles().contains(role);
        } catch (RoleMapper.RoleMappingException e) {
            log.warn("Invalid role name provided: {}", LogSanitizer.sanitize(roleName), e);
            throw new IllegalArgumentException("Invalid role: " + LogSanitizer.sanitize(roleName), e);
        } catch (RuntimeException e) {
            log.error("Error checking user role", e);
            throw e;
        }
    }

    @Override
    @Cacheable(value = "userRoleSetCache", key = "#userId", condition = "#userId != null")
    public Set<R> getSetUserRoles(ID userId) {
        U user = userService.getUserById(userId);
        return user.getRoles();
    }

    @Override
    @PreAuthorize("hasRole('ADMIN')")
    @Cacheable(value = "userRolesResponseCache", key = "#userId", condition = "#userId != null")
    public UserRolesResponse getUserRoles(ID userId) {
        if (userId == null) {
            throw new IllegalArgumentException("User ID cannot be null");
        }

        U user = userService.getUserById(userId);

        List<String> roleNames = new ArrayList<>();
        user.getRoles().forEach(role -> roleNames.add(role.toString()));

        return new UserRolesResponse(
                idConverter.toString(userId),
                user.getUsername(),
                user.getEmail(),
                roleNames
        );
    }

    @Override
    @Transactional
    @PreAuthorize("hasRole('ADMIN')")
    public void bulkUpdateUserRoles(ID userId, List<String> rolesToAdd,
                                    List<String> rolesToRemove, String reason) {
        if (userId == null) {
            throw new IllegalArgumentException("User ID cannot be null");
        }

        if ((rolesToAdd == null || rolesToAdd.isEmpty()) &&
                (rolesToRemove == null || rolesToRemove.isEmpty())) {
            throw new IllegalArgumentException("At least one role operation must be specified");
        }

        log.info("Starting bulk role update by actor '{}'", LogSanitizer.sanitize(getCurrentActor()));

        if (rolesToAdd != null) {
            for (String roleName : rolesToAdd) {
                addRoleToUser(userId, roleName, reason);
            }
        }

        if (rolesToRemove != null) {
            for (String roleName : rolesToRemove) {
                removeRoleFromUser(userId, roleName, reason);
            }
        }

        cacheHelper.evictUserCache(userService.getUserById(userId));

        log.info("Bulk role update completed by actor '{}'", LogSanitizer.sanitize(getCurrentActor()));
    }

    private void validateBasicInputs(ID userId, String roleName) {
        if (userId == null) {
            throw new IllegalArgumentException("User ID cannot be null");
        }

        if (roleName == null || roleName.trim().isEmpty()) {
            throw new IllegalArgumentException("Role name cannot be null or empty");
        }
    }

    /**
     * Enforces self-role-modification policy using the authenticated caller's email/username or AuthUser ID.
     * Fails closed when an authenticated caller's identity cannot be resolved.
     */
    private void enforceSelfModificationPolicy(U targetUser) {
        if (authProperties.getRoleManagement().isAllowSelfRoleModification()) {
            return;
        }

        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated() || "anonymousUser".equals(auth.getPrincipal())) {
            return;
        }

        Object principal = auth.getPrincipal();
        boolean isSelf;
        if (principal instanceof AuthUser<?, ?> currentUser && currentUser.getId() != null && targetUser.getId() != null) {
            isSelf = currentUser.getId().toString().equals(idConverter.toString(targetUser.getId()));
        } else {
            String authName = auth.getName();
            if (authName == null || authName.isBlank()) {
                throw new SecurityException("Cannot verify caller identity for role modification");
            }
            String normalizedAuthName = authName.trim();
            boolean emailMatch = targetUser.getEmail() != null
                    && targetUser.getEmail().equalsIgnoreCase(normalizedAuthName);
            boolean usernameMatch = targetUser.getUsername() != null
                    && targetUser.getUsername().equalsIgnoreCase(normalizedAuthName);
            isSelf = emailMatch || usernameMatch;
        }

        if (isSelf) {
            throw new SecurityException("Self role modification is not allowed");
        }
    }

    private boolean isLastAdminRole(U user, R roleToRemove) {
        R adminRole;
        try {
            adminRole = roleMapper.mapRole("ADMIN");
        } catch (RoleMapper.RoleMappingException e) {
            // Custom role system does not define an ADMIN role
            return false;
        }

        if (adminRole == null || !roleToRemove.equals(adminRole) || !user.getRoles().contains(adminRole)) {
            return false;
        }

        // Fail closed if admin count cannot be verified
        return userService.countAdmins() <= 1;
    }

    private String getCurrentActor() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return (auth != null && auth.getName() != null) ? auth.getName() : "system";
    }
}
