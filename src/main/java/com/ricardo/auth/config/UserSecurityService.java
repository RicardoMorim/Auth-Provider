package com.ricardo.auth.config;

import com.ricardo.auth.core.Role;
import com.ricardo.auth.core.UserService;
import com.ricardo.auth.domain.exceptions.ResourceNotFoundException;
import com.ricardo.auth.domain.user.AuthUser;
import com.ricardo.auth.helper.IdConverter;
import org.springframework.stereotype.Service;

/**
 * The type User security service.
 *
 * @param <U>  the type parameter
 * @param <R>  the type parameter
 * @param <ID> the type parameter
 */
@Service
public class UserSecurityService<U extends AuthUser<ID, R>, R extends Role, ID> {

    private final UserService<U, R, ID> userService;
    private final IdConverter<ID> idConverter;

    /**
     * Instantiates a new User security service.
     *
     * @param userService the user service
     * @param idConverter the id converter
     */
    public UserSecurityService(UserService<U, R, ID> userService, IdConverter<ID> idConverter) {
        this.userService = userService;
        this.idConverter = idConverter;
    }

    /**
     * Is owner boolean.
     *
     * @param email  the email
     * @param userId the user id
     * @return the boolean
     */
    public boolean isOwner(String email, String userId) {
        if (email == null || email.isBlank() || userId == null || userId.isBlank()) {
            return false;
        }
        try {
            ID id = idConverter.fromString(userId.trim());
            U user = userService.getUserById(id);
            return user != null
                    && user.getEmail() != null
                    && user.getEmail().equalsIgnoreCase(email.trim());
        } catch (ResourceNotFoundException | IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Is owner username boolean.
     *
     * @param email    the email
     * @param username the username
     * @return the boolean
     */
    public boolean isOwnerUsername(String email, String username) {
        if (email == null || email.isBlank() || username == null || username.isBlank()) {
            return false;
        }
        try {
            U user = userService.getUserByUserName(username.trim());
            return user != null
                    && user.getEmail() != null
                    && user.getEmail().equalsIgnoreCase(email.trim());
        } catch (ResourceNotFoundException | IllegalArgumentException e) {
            return false;
        }
    }
}