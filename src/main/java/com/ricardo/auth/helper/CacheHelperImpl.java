package com.ricardo.auth.helper;

import com.ricardo.auth.core.Role;
import com.ricardo.auth.domain.user.AuthUser;
import lombok.AllArgsConstructor;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.security.core.GrantedAuthority;

import java.util.Collection;


/**
 * The type Cache helper.
 *
 * @param <U>  the type parameter
 * @param <R>  the type parameter
 * @param <ID> the type parameter
 */
@AllArgsConstructor
public class CacheHelperImpl<U extends AuthUser<ID, R>, R extends Role, ID> implements CacheHelper<U, R, ID> {

    private CacheManager cacheHelper;

    private void evictCache(String cacheName, Object key) {
        Cache cache = cacheHelper.getCache(cacheName);
        if (cache != null) {
            cache.evict(key);
        }
    }

    private void clearCache(String cacheName) {
        Cache cache = cacheHelper.getCache(cacheName);
        if (cache != null) {
            cache.clear();
        }
    }

    @Override
    public void evictUserCache(U user) {
        if (user == null) {
            return;
        }
        if (user.getId() != null) {
            evictCache("userById", user.getId());
            evictCache("getUserRolesCache", user.getId());
            evictCache("userRoleSetCache", user.getId());
            evictCache("userRolesResponseCache", user.getId());
        }
        if (user.getEmail() != null) {
            evictCache("userByEmail", user.getEmail());
            evictCache("userExists", user.getEmail());
        }
        if (user.getUsername() != null) {
            evictCache("userByUsername", user.getUsername());
        }

        Collection<? extends GrantedAuthority> auths = user.getAuthorities();

        if (auths != null) {
            for (GrantedAuthority auth : auths) {
                if (auth != null && auth.getAuthority() != null) {
                    evictCache("usersByRole", auth.getAuthority());
                }
            }
        }

        // Clear role-check & aggregate caches so removed roles/deleted admins never remain stale
        clearCache("userHasRoleCache");
        clearCache("adminCount");
        clearCache("users");
        clearCache("allUsersList");
    }
}
