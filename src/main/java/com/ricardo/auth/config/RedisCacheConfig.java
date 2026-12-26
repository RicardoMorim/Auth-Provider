package com.ricardo.auth.config;

import com.fasterxml.jackson.databind.JavaType;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.hibernate6.Hibernate6Module;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.domain.user.AppRole;
import com.ricardo.auth.domain.user.User;
import com.ricardo.auth.dto.UserRolesResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.cache.CacheManager;
import org.springframework.cache.annotation.EnableCaching;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.cache.RedisCacheConfiguration;
import org.springframework.data.redis.cache.RedisCacheManager;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.GenericJackson2JsonRedisSerializer;
import org.springframework.data.redis.serializer.Jackson2JsonRedisSerializer;
import org.springframework.data.redis.serializer.RedisSerializationContext;
import org.springframework.data.redis.serializer.StringRedisSerializer;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Opt-in Redis caching configuration.
 * <p>
 * Disabled by default ({@code ricardo.auth.cache.enabled=false}) so consumers without Redis are unaffected.
 * Uses safe JSON serialization without Jackson polymorphic default typing to eliminate CWE-502 deserialization risks.
 */
@Configuration
@EnableCaching
@ConditionalOnClass({RedisConnectionFactory.class, RedisCacheManager.class})
@ConditionalOnProperty(prefix = "ricardo.auth.cache", name = "enabled", havingValue = "true", matchIfMissing = false)
public class RedisCacheConfig {

    private final AuthProperties authProperties;

    /**
     * Default no-arg constructor for unit tests and manual instantiation.
     */
    public RedisCacheConfig() {
        this(new AuthProperties());
    }

    /**
     * Instantiates Redis cache configuration with auth properties.
     *
     * @param authProperties the auth properties
     */
    @Autowired
    public RedisCacheConfig(AuthProperties authProperties) {
        this.authProperties = authProperties != null ? authProperties : new AuthProperties();
    }

    private ObjectMapper safeRedisObjectMapper() {
        ObjectMapper mapper = new ObjectMapper();
        mapper.registerModule(new JavaTimeModule());

        Hibernate6Module hbm = new Hibernate6Module();
        hbm.enable(Hibernate6Module.Feature.REPLACE_PERSISTENT_COLLECTIONS);
        mapper.registerModule(hbm);

        // Intentionally NO polymorphic default typing (prevents CWE-502 arbitrary class instantiation)
        return mapper;
    }

    /**
     * Redis template with String keys and safe JSON values.
     *
     * @param connectionFactory the connection factory
     * @return the redis template
     */
    @Bean
    @ConditionalOnMissingBean(name = "redisTemplate")
    public RedisTemplate<String, Object> redisTemplate(RedisConnectionFactory connectionFactory) {
        GenericJackson2JsonRedisSerializer serializer =
                new GenericJackson2JsonRedisSerializer(safeRedisObjectMapper());
        StringRedisSerializer stringSerializer = new StringRedisSerializer();

        RedisTemplate<String, Object> template = new RedisTemplate<>();
        template.setConnectionFactory(connectionFactory);
        template.setKeySerializer(stringSerializer);
        template.setHashKeySerializer(stringSerializer);
        template.setValueSerializer(serializer);
        template.setHashValueSerializer(serializer);
        template.setDefaultSerializer(serializer);
        return template;
    }

    /**
     * Default Redis cache configuration.
     *
     * @return the redis cache configuration
     */
    @Bean
    @ConditionalOnMissingBean(RedisCacheConfiguration.class)
    public RedisCacheConfiguration cacheConfiguration() {
        GenericJackson2JsonRedisSerializer serializer =
                new GenericJackson2JsonRedisSerializer(safeRedisObjectMapper());

        return RedisCacheConfiguration.defaultCacheConfig()
                .entryTtl(Duration.ofMinutes(60))
                .disableCachingNullValues()
                .serializeKeysWith(
                        RedisSerializationContext.SerializationPair.fromSerializer(new StringRedisSerializer())
                )
                .serializeValuesWith(
                        RedisSerializationContext.SerializationPair.fromSerializer(serializer)
                );
    }

    /**
     * Redis cache manager with explicit typed serializers for all known auth caches (no polymorphic typing).
     *
     * @param redisConnectionFactory the redis connection factory
     * @return the redis cache manager
     */
    @Bean
    @ConditionalOnMissingBean(CacheManager.class)
    public RedisCacheManager cacheManager(RedisConnectionFactory redisConnectionFactory) {
        RedisCacheConfiguration defaultConfig = cacheConfiguration();
        ObjectMapper mapper = safeRedisObjectMapper();

        Map<String, RedisCacheConfiguration> perCacheConfigs = new HashMap<>();
        RedisCacheConfiguration userCacheConfig = typedCacheConfig(defaultConfig, mapper, User.class);
        RedisCacheConfiguration userListCacheConfig = typedCacheConfig(
                defaultConfig,
                mapper,
                mapper.getTypeFactory().constructCollectionType(List.class, User.class)
        );
        RedisCacheConfiguration roleSetCacheConfig = typedCacheConfig(
                defaultConfig,
                mapper,
                mapper.getTypeFactory().constructCollectionType(Set.class, AppRole.class)
        );

        perCacheConfigs.put("userById", userCacheConfig);
        perCacheConfigs.put("userByEmail", userCacheConfig);
        perCacheConfigs.put("userByUsername", userCacheConfig);
        perCacheConfigs.put("users", userListCacheConfig);
        perCacheConfigs.put("allUsersList", userListCacheConfig);
        perCacheConfigs.put("userExists", typedCacheConfig(defaultConfig, mapper, Boolean.class));
        perCacheConfigs.put("userHasRoleCache", typedCacheConfig(defaultConfig, mapper, Boolean.class));
        perCacheConfigs.put("adminCount", typedCacheConfig(defaultConfig, mapper, Integer.class));
        perCacheConfigs.put("userRoleSetCache", roleSetCacheConfig);
        perCacheConfigs.put("userRolesResponseCache", typedCacheConfig(defaultConfig, mapper, UserRolesResponse.class));

        return RedisCacheManager.builder(redisConnectionFactory)
                .cacheDefaults(defaultConfig)
                .withInitialCacheConfigurations(perCacheConfigs)
                .build();
    }

    private static <T> RedisCacheConfiguration typedCacheConfig(
            RedisCacheConfiguration base,
            ObjectMapper mapper,
            Class<T> type
    ) {
        Jackson2JsonRedisSerializer<T> serializer = new Jackson2JsonRedisSerializer<>(mapper, type);
        return base.serializeValuesWith(
                RedisSerializationContext.SerializationPair.fromSerializer(serializer)
        );
    }

    private static RedisCacheConfiguration typedCacheConfig(
            RedisCacheConfiguration base,
            ObjectMapper mapper,
            JavaType javaType
    ) {
        Jackson2JsonRedisSerializer<Object> serializer = new Jackson2JsonRedisSerializer<>(mapper, javaType);
        return base.serializeValuesWith(
                RedisSerializationContext.SerializationPair.fromSerializer(serializer)
        );
    }
}
