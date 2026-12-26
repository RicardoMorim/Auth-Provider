package com.ricardo.auth.autoconfig;

import com.ricardo.auth.blocklist.InMemoryTokenBlocklist;
import com.ricardo.auth.blocklist.RedisTokenBlockList;
import com.ricardo.auth.config.GlobalExceptionHandler;
import com.ricardo.auth.config.OpenApiConfig;
import com.ricardo.auth.config.RedisCacheConfig;
import com.ricardo.auth.config.SecurityConfig;
import com.ricardo.auth.config.UserSecurityService;
import com.ricardo.auth.controller.AuthController;
import com.ricardo.auth.controller.CSRFController;
import com.ricardo.auth.controller.PasswordResetController;
import com.ricardo.auth.controller.RoleManagementController;
import com.ricardo.auth.controller.UserController;
import com.ricardo.auth.core.*;
import com.ricardo.auth.domain.user.AppRole;
import com.ricardo.auth.domain.user.User;
import com.ricardo.auth.factory.AuthUserFactory;
import com.ricardo.auth.factory.UserFactory;
import com.ricardo.auth.helper.*;
import com.ricardo.auth.ratelimiter.InMemoryRateLimiter;
import com.ricardo.auth.ratelimiter.RedisRateLimiter;
import com.ricardo.auth.repository.PasswordResetToken.DefaultJpaPasswordResetTokenRepository;
import com.ricardo.auth.repository.PasswordResetToken.PasswordResetTokenRepository;
import com.ricardo.auth.repository.PasswordResetToken.PostgreSqlPasswordResetTokenRepository;
import com.ricardo.auth.repository.refreshToken.DefaultJpaRefreshTokenRepository;
import com.ricardo.auth.repository.refreshToken.PostgreSQLRefreshTokenRepository;
import com.ricardo.auth.repository.refreshToken.RefreshTokenRepository;
import com.ricardo.auth.repository.user.DefaultUserJpaRepository;
import com.ricardo.auth.repository.user.UserPostgreSQLRepository;
import com.ricardo.auth.repository.user.UserRepository;
import com.ricardo.auth.security.JwtAuthFilter;
import com.ricardo.auth.service.*;
import com.zaxxer.hikari.HikariDataSource;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.AnyNestedCondition;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.cache.CacheManager;
import org.springframework.cache.annotation.EnableCaching;
import org.springframework.cache.concurrent.ConcurrentMapCacheManager;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.Order;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.connection.RedisPassword;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceClientConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.util.StringUtils;

import javax.sql.DataSource;
import java.util.Properties;
import java.util.UUID;

/**
 * Auto-configuration for Ricardo Auth Starter.
 * <p>
 * Uses explicit {@link Import} and {@link ConditionalOnMissingBean} bean definitions instead of
 * broad {@code @ComponentScan} so consumer applications retain full control over bean overrides,
 * security filter chains, caching, and verifier-only deployments.
 */
@AutoConfiguration(beforeName = "org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration")
@EnableCaching
@ConditionalOnClass({User.class, JwtService.class})
@ConditionalOnProperty(prefix = "ricardo.auth", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(AuthProperties.class)
@Import({
        SecurityConfig.class,
        RedisCacheConfig.class,
        OpenApiConfig.class,
        GlobalExceptionHandler.class
})
public class AuthAutoConfiguration {
    private static final Logger logger = LoggerFactory.getLogger(AuthAutoConfiguration.class);
    private static final String PASSWORD_RESET_RATE_LIMIT_PREFIX = "ricardo:auth:rate-limit:password-reset:";

    // ========== CRYPTO & JWT ==========

    /**
     * Default RSA key provider: uses {@link PemRsaKeyProvider} when {@code ricardo.auth.jwt.rsa.public-key-pem}
     * is configured (supporting both full issuer and public-key-only verifier modes), otherwise falls back to
     * {@link InMemoryRsaKeyProvider}.
     *
     * @param authProperties the auth properties
     * @return the rsa key provider
     */
    @Bean
    @ConditionalOnMissingBean(RsaKeyProvider.class)
    public RsaKeyProvider rsaKeyProvider(AuthProperties authProperties) {
        AuthProperties.Jwt jwtCfg = authProperties.getJwt();
        AuthProperties.Jwt.Rsa rsaCfg = jwtCfg != null ? jwtCfg.getRsa() : null;
        if (rsaCfg != null && StringUtils.hasText(rsaCfg.getPublicKeyPem())) {
            String effectiveKid = StringUtils.hasText(rsaCfg.getKeyId())
                    ? rsaCfg.getKeyId()
                    : jwtCfg.getKid();
            return new PemRsaKeyProvider(rsaCfg.getPublicKeyPem(), rsaCfg.getPrivateKeyPem(), effectiveKid);
        }
        return new InMemoryRsaKeyProvider();
    }

    /**
     * Jwt service.
     *
     * @param authProperties the auth properties
     * @param rsaKeyProvider the rsa key provider
     * @return the jwt service
     */
    @Bean
    @ConditionalOnMissingBean(JwtService.class)
    public JwtService jwtService(AuthProperties authProperties, RsaKeyProvider rsaKeyProvider) {
        return new JwtServiceImpl(authProperties, rsaKeyProvider);
    }

    // ========== COMMON SERVICES ==========

    /**
     * Login lockout service (bounded in-memory default; pluggable with Redis or custom implementations).
     *
     * @param authProperties the auth properties
     * @return the login lockout service
     */
    @Bean
    @ConditionalOnMissingBean(LoginLockoutService.class)
    public LoginLockoutService loginLockoutService(AuthProperties authProperties) {
        return new InMemoryLoginLockoutService(authProperties);
    }

    /**
     * Fallback in-memory {@link CacheManager} when opt-in Redis caching ({@code ricardo.auth.cache.enabled})
     * is disabled and the consumer has not provided a custom {@link CacheManager}.
     *
     * @return the default cache manager
     */
    @Bean
    @ConditionalOnMissingBean(CacheManager.class)
    public CacheManager defaultCacheManager() {
        return new ConcurrentMapCacheManager();
    }

    /**
     * User service.
     *
     * @param userRepository the user repository
     * @param eventPublisher the event publisher
     * @param cacheManager   the cache helper
     * @return the user service
     */
    @Bean
    @ConditionalOnMissingBean(UserService.class)
    public UserService<User, AppRole, UUID> userService(
            UserRepository<User, AppRole, UUID> userRepository,
            EventPublisher eventPublisher,
            CacheHelper<User, AppRole, UUID> cacheManager
    ) {
        return new UserServiceImpl<>(userRepository, eventPublisher, cacheManager);
    }

    /**
     * User security service.
     *
     * @param userService the user service
     * @param idConverter the id converter
     * @return the user security service
     */
    @Bean
    @ConditionalOnMissingBean(UserSecurityService.class)
    public UserSecurityService<User, AppRole, UUID> userSecurityService(
            UserService<User, AppRole, UUID> userService,
            IdConverter<UUID> idConverter
    ) {
        return new UserSecurityService<>(userService, idConverter);
    }

    /**
     * Refresh token service.
     *
     * @param refreshTokenRepository the refresh token repository
     * @param userService            the user service
     * @param authProperties         the auth properties
     * @return the refresh token service
     */
    @Bean
    @ConditionalOnMissingBean(RefreshTokenService.class)
    @ConditionalOnProperty(prefix = "ricardo.auth.refresh-tokens", name = "enabled", havingValue = "true", matchIfMissing = true)
    public RefreshTokenService<User, AppRole, UUID> refreshTokenService(
            RefreshTokenRepository refreshTokenRepository,
            UserService<User, AppRole, UUID> userService,
            AuthProperties authProperties
    ) {
        return new RefreshTokenServiceImpl<>(refreshTokenRepository, userService, authProperties);
    }

    /**
     * Scheduled refresh token cleanup service.
     *
     * @param refreshTokenRepository the refresh token repository
     * @param authProperties         the auth properties
     * @return the refresh token cleanup service
     */
    @Bean
    @ConditionalOnMissingBean(RefreshTokenCleanupService.class)
    @ConditionalOnProperty(prefix = "ricardo.auth.refresh-tokens", name = "enabled", havingValue = "true", matchIfMissing = true)
    public RefreshTokenCleanupService refreshTokenCleanupService(
            RefreshTokenRepository refreshTokenRepository,
            AuthProperties authProperties
    ) {
        return new RefreshTokenCleanupService(refreshTokenRepository, authProperties);
    }

    /**
     * Scheduled password reset token cleanup service.
     *
     * @param tokenRepository the password reset token repository
     * @param authProperties  the auth properties
     * @return the password reset cleanup service
     */
    @Bean
    @ConditionalOnMissingBean(PasswordResetCleanupService.class)
    @ConditionalOnProperty(prefix = "ricardo.auth.password-reset", name = "enabled", havingValue = "true", matchIfMissing = true)
    public PasswordResetCleanupService passwordResetCleanupService(
            PasswordResetTokenRepository tokenRepository,
            AuthProperties authProperties
    ) {
        return new PasswordResetCleanupService(tokenRepository, authProperties);
    }

    /**
     * User details service.
     *
     * @param userService the user service
     * @return the user details service
     */
    @Bean
    @ConditionalOnMissingBean(UserDetailsServiceImpl.class)
    public UserDetailsServiceImpl<User, AppRole, UUID> userDetailsService(UserService<User, AppRole, UUID> userService) {
        return new UserDetailsServiceImpl<>(userService);
    }

    /**
     * Jwt auth filter bean (servlet auto-registration is explicitly disabled below so it runs only
     * inside configured Spring Security filter chains).
     *
     * @param jwtService     the jwt service
     * @param tokenBlocklist the token blocklist
     * @param authProperties the auth properties
     * @return the jwt auth filter
     */
    @Bean
    @ConditionalOnMissingBean(JwtAuthFilter.class)
    public JwtAuthFilter jwtAuthFilter(JwtService jwtService, TokenBlocklist tokenBlocklist, AuthProperties authProperties) {
        return new JwtAuthFilter(jwtService, tokenBlocklist, authProperties);
    }

    /**
     * Prevents Spring Boot from registering {@link JwtAuthFilter} as a global servlet container filter
     * outside Spring Security filter chains, avoiding unintended 401 interceptions on consumer routes.
     *
     * @param jwtAuthFilter the jwt auth filter
     * @return the disabled filter registration bean
     */
    @Bean
    @ConditionalOnMissingBean(name = "jwtAuthFilterRegistration")
    public FilterRegistrationBean<JwtAuthFilter> jwtAuthFilterRegistration(JwtAuthFilter jwtAuthFilter) {
        FilterRegistrationBean<JwtAuthFilter> registration = new FilterRegistrationBean<>(jwtAuthFilter);
        registration.setEnabled(false);
        return registration;
    }

    /**
     * Password policy service.
     *
     * @param authProperties the auth properties
     * @return the password policy service
     */
    @Bean
    @ConditionalOnMissingBean(PasswordPolicyService.class)
    public PasswordPolicyService passwordPolicyService(AuthProperties authProperties) {
        return new PasswordPolicy(authProperties);
    }

    /**
     * App role mapper.
     *
     * @return the role mapper
     */
    @Bean
    @ConditionalOnMissingBean(name = "appRoleMapper")
    public RoleMapper<AppRole> appRoleMapper() {
        return new AppRoleMapper();
    }

    // ========== CONTROLLERS (DISABLED IN VERIFIER-ONLY MODE) ==========

    /**
     * Auth controller.
     */
    @Bean
    @ConditionalOnMissingBean(AuthController.class)
    @ConditionalOnProperty(prefix = "ricardo.auth.security", name = "endpoints-enabled", havingValue = "true", matchIfMissing = true)
    @ConditionalOnProperty(prefix = "ricardo.auth.controllers", name = "auth.enabled", havingValue = "true", matchIfMissing = true)
    public AuthController<User, AppRole, UUID> authController(
            JwtService jwtService,
            AuthenticationManager authManager,
            ObjectProvider<RefreshTokenService<User, AppRole, UUID>> refreshTokenServiceProvider,
            AuthProperties authProperties,
            TokenBlocklist tokenBlocklist,
            EventPublisher publisher,
            UserService<User, AppRole, UUID> userService
    ) {
        return new AuthController<>(
                jwtService,
                authManager,
                refreshTokenServiceProvider.getIfAvailable(),
                authProperties,
                tokenBlocklist,
                publisher,
                userService
        );
    }

    /**
     * User controller.
     */
    @Bean
    @ConditionalOnMissingBean(UserController.class)
    @ConditionalOnProperty(prefix = "ricardo.auth.security", name = "endpoints-enabled", havingValue = "true", matchIfMissing = true)
    @ConditionalOnProperty(prefix = "ricardo.auth.controllers", name = "user.enabled", havingValue = "true", matchIfMissing = true)
    public UserController<User, AppRole, UUID> userController(
            UserService<User, AppRole, UUID> userService,
            AuthUserFactory<User, AppRole, UUID> userBuilder,
            IdConverter<UUID> idConverter
    ) {
        return new UserController<>(userService, userBuilder, idConverter);
    }

    /**
     * CSRF token controller.
     */
    @Bean
    @ConditionalOnMissingBean(CSRFController.class)
    @ConditionalOnProperty(prefix = "ricardo.auth.security", name = "endpoints-enabled", havingValue = "true", matchIfMissing = true)
    public CSRFController csrfController(CsrfTokenRepository csrfTokenRepository) {
        return new CSRFController(csrfTokenRepository);
    }

    /**
     * Password reset controller.
     */
    @Bean
    @ConditionalOnMissingBean(PasswordResetController.class)
    @ConditionalOnProperty(prefix = "ricardo.auth.security", name = "endpoints-enabled", havingValue = "true", matchIfMissing = true)
    @ConditionalOnProperty(prefix = "ricardo.auth.password-reset", name = "enabled", havingValue = "true", matchIfMissing = true)
    public PasswordResetController passwordResetController(
            PasswordResetService passwordResetService,
            @Qualifier("passwordResetRateLimiter") RateLimiter rateLimiter,
            EventPublisher eventPublisher,
            AuthProperties authProperties,
            IpResolver ipResolver
    ) {
        return new PasswordResetController(passwordResetService, rateLimiter, eventPublisher, authProperties, ipResolver);
    }

    /**
     * Role management controller.
     */
    @Bean
    @ConditionalOnMissingBean(RoleManagementController.class)
    @ConditionalOnProperty(prefix = "ricardo.auth.security", name = "endpoints-enabled", havingValue = "true", matchIfMissing = true)
    public RoleManagementController<User, AppRole, UUID> roleManagementController(
            RoleService<User, AppRole, UUID> roleService,
            UserService<User, AppRole, UUID> userService,
            VoConverter userVoConverter
    ) {
        return new RoleManagementController<>(roleService, userService, userVoConverter);
    }

    // ========== REDIS CONNECTION (CONDITIONAL) ==========

    /**
     * Condition matching when any Auth-Provider Redis feature is explicitly enabled.
     */
    static class RedisRequiredCondition extends AnyNestedCondition {
        RedisRequiredCondition() {
            super(ConfigurationPhase.PARSE_CONFIGURATION);
        }

        @ConditionalOnProperty(prefix = "ricardo.auth.cache", name = "enabled", havingValue = "true")
        static class CacheEnabled {
        }

        @ConditionalOnProperty(prefix = "ricardo.auth.rate-limiter", name = "type", havingValue = "redis")
        static class RedisRateLimiterEnabled {
        }

        @ConditionalOnProperty(prefix = "ricardo.auth.token-blocklist", name = "type", havingValue = "redis")
        static class RedisBlocklistEnabled {
        }
    }

    /**
     * Auto-configured Redis connection factory only when a Redis-backed auth feature is enabled
     * and the consuming application has not already declared its own {@link RedisConnectionFactory}.
     */
    @Configuration
    @ConditionalOnClass(LettuceConnectionFactory.class)
    @Conditional(RedisRequiredCondition.class)
    static class RedisConnectionConfig {

        @Bean
        @ConditionalOnMissingBean(RedisConnectionFactory.class)
        public RedisConnectionFactory redisConnectionFactory(AuthProperties properties) {
            AuthProperties.Redis redisCfg = properties.getRedis();
            RedisStandaloneConfiguration config = new RedisStandaloneConfiguration(
                    redisCfg.getHost(),
                    redisCfg.getPort()
            );
            if (StringUtils.hasText(redisCfg.getPassword())) {
                config.setPassword(RedisPassword.of(redisCfg.getPassword()));
            }
            config.setDatabase(redisCfg.getDatabase());

            LettuceClientConfiguration.LettuceClientConfigurationBuilder clientBuilder =
                    LettuceClientConfiguration.builder();
            if (redisCfg.isSsl()) {
                clientBuilder.useSsl();
            }

            return new LettuceConnectionFactory(config, clientBuilder.build());
        }
    }

    // ========== DATASOURCE / JDBC (POSTGRESQL MODE) ==========

    @Bean
    @ConditionalOnProperty(prefix = "ricardo.auth.repository", name = "type", havingValue = "POSTGRESQL")
    @ConditionalOnMissingBean(JdbcTemplate.class)
    public JdbcTemplate jdbcTemplate(DataSource ds) {
        return new JdbcTemplate(ds);
    }

    @Bean
    @ConditionalOnMissingBean(DataSource.class)
    @ConditionalOnProperty(prefix = "ricardo.auth.repository", name = "type", havingValue = "POSTGRESQL")
    public DataSource dataSource(AuthProperties properties) {
        HikariDataSource ds = new HikariDataSource();
        ds.setJdbcUrl(properties.getRepository().getDatabase().getUrl());
        ds.setUsername(properties.getRepository().getDatabase().getUsername());
        ds.setPassword(properties.getRepository().getDatabase().getPassword());
        ds.setDriverClassName(properties.getRepository().getDatabase().getDriverClassName());
        return ds;
    }

    @Bean
    @ConditionalOnMissingBean(VoConverter.class)
    public UserVoConverter userVoConverter() {
        return new UserVoConverter();
    }

    @Bean
    @ConditionalOnMissingBean(CacheHelper.class)
    public CacheHelper<User, AppRole, UUID> cacheHelper(CacheManager cacheManager) {
        return new CacheHelperImpl<>(cacheManager);
    }

    // ========== JPA CONFIGURATION ==========

    @Configuration
    @ConditionalOnProperty(prefix = "ricardo.auth.repository", name = "type", havingValue = "JPA", matchIfMissing = true)
    @EntityScan(basePackages = "com.ricardo.auth.domain")
    @EnableJpaRepositories(
            basePackages = "com.ricardo.auth.repository",
            includeFilters = @ComponentScan.Filter(
                    type = FilterType.ASSIGNABLE_TYPE,
                    classes = {DefaultUserJpaRepository.class, DefaultJpaRefreshTokenRepository.class, DefaultJpaPasswordResetTokenRepository.class}
            )
    )
    static class JpaConfiguration {
        // JPA configuration is handled by annotations
    }

    // ========== IP RESOLVER ==========

    @Configuration
    @ConditionalOnMissingBean(IpResolver.class)
    static class IpResolverConfig {
        @Bean
        public IpResolver ipResolver(AuthProperties authProperties) {
            return new SimpleIpResolver(authProperties);
        }
    }

    // ========== POSTGRESQL REPOSITORIES & SCHEMA INITIALIZERS ==========

    @Configuration
    @ConditionalOnProperty(prefix = "ricardo.auth.repository", name = "type", havingValue = "POSTGRESQL")
    static class PostgreSQLRepositoryConfiguration {

        @Bean
        @ConditionalOnMissingBean(RefreshTokenRepository.class)
        public RefreshTokenRepository refreshTokenRepository(
                JdbcTemplate jdbcTemplate,
                AuthProperties authProperties
        ) {
            logger.info("Creating PostgreSQL Refresh Token Repository");
            return new PostgreSQLRefreshTokenRepository(jdbcTemplate, authProperties);
        }

        @Bean
        @ConditionalOnMissingBean(UserRepository.class)
        public UserRepository<User, AppRole, UUID> userRepository(
                UserRowMapper<User, AppRole, UUID> userRowMapper,
                UserSqlParameterMapper<User> userSqlParameterMapper,
                RoleMapper<AppRole> roleMapper,
                IdConverter<UUID> idConverter,
                DataSource dataSource
        ) {
            logger.info("Creating PostgreSQL User Repository");
            return new UserPostgreSQLRepository<>(
                    userRowMapper,
                    userSqlParameterMapper,
                    roleMapper,
                    idConverter,
                    dataSource
            );
        }

        @Bean
        @ConditionalOnMissingBean(PasswordResetTokenRepository.class)
        public PasswordResetTokenRepository passwordResetTokenRepository(
                DataSource dataSource,
                AuthProperties authProperties
        ) {
            logger.info("Creating PostgreSQL Password Reset Token Repository");
            return new PostgreSqlPasswordResetTokenRepository(dataSource, authProperties);
        }

        @Bean("userSchemaInitializer")
        @Order(1)
        @ConditionalOnMissingBean(name = "userSchemaInitializer")
        public UserSchemaInitializer userSchemaInitializer(JdbcTemplate jdbcTemplate) {
            return new UserSchemaInitializer(jdbcTemplate);
        }

        @Bean("PasswordResetTokenSchemaInitializer")
        @Order(2)
        @DependsOn("userSchemaInitializer")
        @ConditionalOnMissingBean(name = "PasswordResetTokenSchemaInitializer")
        public PasswordResetTokenSchemaInitializer passwordResetTokenSchemaInitializer(
                JdbcTemplate jdbcTemplate,
                AuthProperties authProperties
        ) {
            return new PasswordResetTokenSchemaInitializer(jdbcTemplate, authProperties);
        }

        @Bean("RefreshTokenSchemaInitializer")
        @Order(3)
        @DependsOn("userSchemaInitializer")
        @ConditionalOnMissingBean(name = "RefreshTokenSchemaInitializer")
        public RefreshTokenSchemaInitializer refreshTokenSchemaInitializer(JdbcTemplate jdbcTemplate) {
            return new RefreshTokenSchemaInitializer(jdbcTemplate);
        }
    }

    /**
     * Refresh token PostgreSQL schema initializer.
     */
    public static class RefreshTokenSchemaInitializer {

        private final JdbcTemplate jdbcTemplate;

        public RefreshTokenSchemaInitializer(JdbcTemplate jdbcTemplate) {
            this.jdbcTemplate = jdbcTemplate;
        }

        @PostConstruct
        public void initializeSchema() {
            try {
                createTableIfNotExists(jdbcTemplate);
                createIndexes(jdbcTemplate);
                logger.info("RefreshToken schema initialization completed successfully");
            } catch (Exception e) {
                logger.error("Failed to initialize RefreshToken schema", e);
                throw new RuntimeException("RefreshToken schema initialization failed", e);
            }
        }

        private void createTableIfNotExists(JdbcTemplate jdbcTemplate) {
            jdbcTemplate.execute("CREATE EXTENSION IF NOT EXISTS \"pgcrypto\"");

            String createTableSql = """
                    CREATE TABLE IF NOT EXISTS refresh_tokens (
                        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                        token VARCHAR(1000) UNIQUE NOT NULL,
                        user_email VARCHAR(255) NOT NULL,
                        expiry_date TIMESTAMP WITH TIME ZONE NOT NULL,
                        revoked BOOLEAN NOT NULL DEFAULT FALSE,
                        created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
                        version BIGINT NOT NULL DEFAULT 0,
                        FOREIGN KEY (user_email) REFERENCES users(email) ON DELETE CASCADE ON UPDATE CASCADE
                    )
                    """;

            jdbcTemplate.execute(createTableSql);
            logger.debug("Table 'refresh_tokens' created or already exists");
        }

        private void createIndexes(JdbcTemplate jdbcTemplate) {
            String[] indexStatements = {
                    "CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_email ON refresh_tokens(user_email)",
                    "CREATE INDEX IF NOT EXISTS idx_refresh_tokens_token ON refresh_tokens(token)",
                    "CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expiry_date ON refresh_tokens(expiry_date)",
                    "CREATE INDEX IF NOT EXISTS idx_refresh_tokens_revoked ON refresh_tokens(revoked)",
                    "CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_email_revoked ON refresh_tokens(user_email, revoked)",
                    "CREATE INDEX IF NOT EXISTS idx_refresh_tokens_revoked_expiry ON refresh_tokens(revoked, expiry_date)",
                    "CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_email_expiry ON refresh_tokens(user_email, expiry_date)",
                    "CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_email_created_at_desc ON refresh_tokens(user_email, created_at DESC);"
            };
            for (String indexSql : indexStatements) {
                jdbcTemplate.execute(indexSql);
            }

            logger.debug("All indexes created or already exist");
        }
    }

    /**
     * User PostgreSQL schema initializer.
     */
    public static class UserSchemaInitializer {

        private final JdbcTemplate jdbcTemplate;

        public UserSchemaInitializer(JdbcTemplate jdbcTemplate) {
            this.jdbcTemplate = jdbcTemplate;
        }

        @PostConstruct
        public void initializeSchema() {
            try {
                createUserTablesIfNotExists(jdbcTemplate);
                createUserIndexes(jdbcTemplate);
                logger.info("User schema initialization completed successfully");
            } catch (Exception e) {
                logger.error("Failed to initialize User schema", e);
                throw new RuntimeException("User schema initialization failed", e);
            }
        }

        private void createUserTablesIfNotExists(JdbcTemplate jdbcTemplate) {
            jdbcTemplate.execute("CREATE EXTENSION IF NOT EXISTS \"pgcrypto\"");

            String createUsersTableSql = """
                    CREATE TABLE IF NOT EXISTS users (
                        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                        username VARCHAR(255) UNIQUE NOT NULL,
                        email VARCHAR(255) UNIQUE NOT NULL,
                        password VARCHAR(255) NOT NULL,
                        version BIGINT DEFAULT 0,
                        created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
                        updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
                    )
                    """;

            jdbcTemplate.execute(createUsersTableSql);
            logger.debug("Table 'users' created or already exists");

            String createUserRolesTableSql = """
                    CREATE TABLE IF NOT EXISTS user_roles (
                        user_id UUID NOT NULL,
                        role VARCHAR(50) NOT NULL,
                        PRIMARY KEY (user_id, role),
                        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                    )
                    """;

            jdbcTemplate.execute(createUserRolesTableSql);
            logger.debug("Table 'user_roles' created or already exists");
        }

        private void createUserIndexes(JdbcTemplate jdbcTemplate) {
            String[] indexStatements = {
                    "CREATE INDEX IF NOT EXISTS idx_users_created_at ON users(created_at)",
                    "CREATE INDEX IF NOT EXISTS idx_users_updated_at ON users(updated_at)",
                    "CREATE INDEX IF NOT EXISTS idx_users_version ON users(version)",
                    "CREATE INDEX IF NOT EXISTS idx_users_created_updated ON users(created_at, updated_at)",
                    "CREATE INDEX IF NOT EXISTS idx_user_roles_user_id ON user_roles(user_id)",
                    "CREATE INDEX IF NOT EXISTS idx_user_roles_role ON user_roles(role)",
                    "CREATE INDEX IF NOT EXISTS idx_user_roles_role_user_id ON user_roles(role, user_id)"
            };

            for (String indexSql : indexStatements) {
                jdbcTemplate.execute(indexSql);
            }
        }
    }

    /**
     * Password reset token PostgreSQL schema initializer.
     */
    public static class PasswordResetTokenSchemaInitializer {

        private final AuthProperties authProperties;
        private final JdbcTemplate jdbcTemplate;

        public PasswordResetTokenSchemaInitializer(JdbcTemplate jdbcTemplate, AuthProperties authProperties) {
            this.authProperties = authProperties;
            this.jdbcTemplate = jdbcTemplate;
        }

        @PostConstruct
        public void initializeSchema() {
            try {
                createPasswordResetTokenTableIfNotExists(jdbcTemplate);
                createPasswordResetTokenIndexes(jdbcTemplate);
                logger.info("Password Reset Token schema initialization completed successfully");
            } catch (Exception e) {
                logger.error("Failed to initialize Password Reset Token schema", e);
                throw new RuntimeException("Password Reset Token schema initialization failed", e);
            }
        }

        private void createPasswordResetTokenTableIfNotExists(JdbcTemplate jdbcTemplate) {
            jdbcTemplate.execute("CREATE EXTENSION IF NOT EXISTS \"pgcrypto\"");

            String tableName = getValidatedPasswordResetTableName();

            String createTableSql = String.format("""
                    CREATE TABLE IF NOT EXISTS %s (
                        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                        token VARCHAR(1000) UNIQUE NOT NULL,
                        email VARCHAR(255) NOT NULL,
                        expiry_date TIMESTAMP WITH TIME ZONE NOT NULL,
                        used BOOLEAN NOT NULL DEFAULT FALSE,
                        used_at TIMESTAMP WITH TIME ZONE,
                        created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
                        FOREIGN KEY (email) REFERENCES users(email) ON DELETE CASCADE ON UPDATE CASCADE
                    )
                    """, tableName);
            jdbcTemplate.execute(createTableSql);
            logger.debug("Reset Password token Table created or already exists");
        }

        private void createPasswordResetTokenIndexes(JdbcTemplate jdbcTemplate) {
            String tableName = getValidatedPasswordResetTableName();
            String[] indexStatements = {
                    String.format("CREATE UNIQUE INDEX IF NOT EXISTS idx_%s_token ON %s(token)", tableName, tableName),
                    String.format("CREATE INDEX IF NOT EXISTS idx_%s_email ON %s(email)", tableName, tableName),
                    String.format("CREATE INDEX IF NOT EXISTS idx_%s_expiry_date ON %s(expiry_date)", tableName, tableName),
                    String.format("CREATE INDEX IF NOT EXISTS idx_%s_used ON %s(used)", tableName, tableName),
                    String.format("CREATE INDEX IF NOT EXISTS idx_%s_used_expiry ON %s(used, expiry_date)", tableName, tableName),
                    String.format("CREATE INDEX IF NOT EXISTS idx_%s_email_created ON %s(email, created_at)", tableName, tableName),
                    String.format("CREATE INDEX IF NOT EXISTS idx_%s_email_active ON %s(email, used, expiry_date)", tableName, tableName)
            };

            for (String indexSql : indexStatements) {
                jdbcTemplate.execute(indexSql);
            }

            logger.debug("All password reset token indexes created or already exist");
        }

        private String getValidatedPasswordResetTableName() {
            String tableName = authProperties.getRepository().getDatabase().getPasswordResetTokensTable();
            if (tableName == null || tableName.isBlank() || !tableName.matches("^[a-zA-Z_][a-zA-Z0-9_]*$")) {
                throw new IllegalArgumentException("Invalid table name: " + tableName);
            }
            return tableName;
        }
    }

    // ========== RATE LIMITERS ==========

    @Configuration
    @ConditionalOnProperty(prefix = "ricardo.auth.rate-limiter", name = "type", havingValue = "memory", matchIfMissing = true)
    static class MemoryRateLimiterConfig {
        @Bean(name = {"generalRateLimiter", "inMemoryRateLimiter"})
        @ConditionalOnMissingBean(name = "generalRateLimiter")
        public RateLimiter memoryRateLimiter(AuthProperties authProperties) {
            return new InMemoryRateLimiter(authProperties);
        }
    }

    @Configuration
    @ConditionalOnClass(name = "org.springframework.data.redis.core.RedisTemplate")
    @ConditionalOnProperty(prefix = "ricardo.auth.rate-limiter", name = "type", havingValue = "redis")
    static class RedisRateLimiterConfig {
        @Bean(name = {"generalRateLimiter", "redisRateLimiter"})
        @ConditionalOnMissingBean(name = "generalRateLimiter")
        public RateLimiter redisRateLimiter(
                RedisTemplate<String, String> redisTemplate,
                AuthProperties authProperties
        ) {
            return new RedisRateLimiter(redisTemplate, authProperties);
        }
    }

    @Configuration
    @ConditionalOnProperty(prefix = "ricardo.auth.rate-limiter", name = "type", havingValue = "memory", matchIfMissing = true)
    @ConditionalOnMissingBean(name = "passwordResetRateLimiter")
    static class PasswordResetMemoryRateLimiterConfig {
        @Bean("passwordResetRateLimiter")
        public RateLimiter passwordResetMemoryRateLimiter(AuthProperties authProperties) {
            InMemoryRateLimiter limiter = new InMemoryRateLimiter(authProperties);
            int maxAttempts = authProperties.getPasswordReset().getMaxAttempts();
            long timeWindowMs = authProperties.getPasswordReset().getTimeWindowMs();
            limiter.changeSettings(maxAttempts, timeWindowMs);
            logger.debug("Configured Password Reset Memory Rate Limiter: maxAttempts={}, windowMs={}", maxAttempts, timeWindowMs);
            return limiter;
        }
    }

    @Configuration
    @ConditionalOnClass(name = "org.springframework.data.redis.core.RedisTemplate")
    @ConditionalOnProperty(prefix = "ricardo.auth.rate-limiter", name = "type", havingValue = "redis")
    @ConditionalOnMissingBean(name = "passwordResetRateLimiter")
    static class PasswordResetRedisRateLimiterConfig {
        @Bean("passwordResetRateLimiter")
        public RateLimiter passwordResetRedisRateLimiter(
                RedisTemplate<String, String> redisTemplate,
                AuthProperties authProperties
        ) {
            RedisRateLimiter limiter = new RedisRateLimiter(redisTemplate, authProperties, PASSWORD_RESET_RATE_LIMIT_PREFIX);
            int maxAttempts = authProperties.getPasswordReset().getMaxAttempts();
            long timeWindowMs = authProperties.getPasswordReset().getTimeWindowMs();
            limiter.changeSettings(maxAttempts, timeWindowMs);
            logger.debug("Configured Password Reset Redis Rate Limiter: maxAttempts={}, windowMs={}", maxAttempts, timeWindowMs);
            return limiter;
        }
    }

    // ========== TOKEN BLOCKLIST ==========

    @Configuration
    @ConditionalOnClass(name = "org.springframework.data.redis.core.RedisTemplate")
    @ConditionalOnProperty(prefix = "ricardo.auth.token-blocklist", name = "type", havingValue = "redis")
    static class RedisBlocklistConfig {
        @Bean(name = "RedisTokenBlocklist")
        @ConditionalOnMissingBean(TokenBlocklist.class)
        public TokenBlocklist redisTokenBlocklist(
                RedisTemplate<String, String> redisTemplate,
                AuthProperties authProperties
        ) {
            return new RedisTokenBlockList(redisTemplate, authProperties.getJwt().getAccessTokenExpiration());
        }
    }

    @Configuration
    @ConditionalOnMissingBean(TokenBlocklist.class)
    @ConditionalOnProperty(prefix = "ricardo.auth.token-blocklist", name = "type", havingValue = "memory", matchIfMissing = true)
    static class MemoryBlocklistConfig {
        @Bean(name = "InMemoryTokenBlocklist")
        @ConditionalOnMissingBean(TokenBlocklist.class)
        public TokenBlocklist inMemoryTokenBlocklist(AuthProperties authProperties) {
            return new InMemoryTokenBlocklist(authProperties);
        }
    }

    // ========== FACTORIES, CONVERTERS, MAIL, EVENTS, MAPPERS ==========

    @Configuration
    @ConditionalOnMissingBean(AuthUserFactory.class)
    static class AuthUserFactoryConfig {
        @Bean
        public AuthUserFactory<User, AppRole, UUID> authUserFactory(
                PasswordPolicyService passwordPolicyService,
                PasswordEncoder passwordEncoder
        ) {
            return new UserFactory(passwordEncoder, passwordPolicyService);
        }
    }

    @Configuration
    @ConditionalOnMissingBean(IdConverter.class)
    static class IdConverterConfig {
        @Bean
        public IdConverter<UUID> idConverter() {
            return new UUIDConverter();
        }
    }

    @Configuration
    @ConditionalOnClass(JavaMailSender.class)
    @ConditionalOnMissingBean(EmailSenderService.class)
    static class EmailSenderServiceConfig {
        @Bean
        public EmailSenderService emailSenderService(JavaMailSender javaMailSender, AuthProperties properties) {
            return new EmailSenderServiceImpl(javaMailSender, properties);
        }
    }

    @Configuration
    @ConditionalOnClass(JavaMailSender.class)
    @ConditionalOnMissingBean(JavaMailSender.class)
    static class JavaMailSenderConfig {
        @Bean
        public JavaMailSender javaMailSender(AuthProperties properties) {
            JavaMailSenderImpl sender = new JavaMailSenderImpl();
            AuthProperties.Email emailCfg = properties.getEmail();

            boolean hasPassword = emailCfg != null && StringUtils.hasText(emailCfg.getPassword());
            boolean hasUsername = emailCfg != null && StringUtils.hasText(emailCfg.getFromAddress());

            if (!hasPassword) {
                logger.warn("Email password not configured (ricardo.auth.email.password). Email sending will be disabled.");
            }
            if (!hasUsername) {
                logger.warn("Email from-address not configured (ricardo.auth.email.from-address). Email sending will be disabled.");
            }

            if (!hasPassword || !hasUsername) {
                return sender;
            }

            sender.setUsername(emailCfg.getFromAddress());
            sender.setPassword(emailCfg.getPassword());
            sender.setPort(emailCfg.getPort());
            sender.setHost(emailCfg.getHost());

            Properties props = sender.getJavaMailProperties();
            props.put("mail.smtp.auth", "true");
            props.put("mail.smtp.starttls.enable", "true");
            props.put("mail.smtp.starttls.required", "true");
            props.put("mail.smtp.ssl.checkserveridentity", "true");

            return sender;
        }
    }

    @Configuration
    @ConditionalOnMissingBean(Publisher.class)
    static class EventPublisherConfig {
        @Bean
        public EventPublisher eventPublisher(ApplicationEventPublisher publisher) {
            return new EventPublisher(publisher);
        }
    }

    @Configuration
    @ConditionalOnMissingBean(UserRowMapper.class)
    static class UserRowMapperConfig {
        @Bean
        public UserRowMapper<User, AppRole, UUID> userRowMapper(IdConverter<UUID> idConverter) {
            return new UserRowMapperImpl(idConverter);
        }
    }

    @Configuration
    @ConditionalOnMissingBean(UserSqlParameterMapper.class)
    static class UserSqlParameterMapperConfig {
        @Bean
        public UserSqlParameterMapper<User> userSqlParameterMapper() {
            return new UserSqlMapper();
        }
    }

    @Configuration
    @ConditionalOnMissingBean(PasswordResetService.class)
    static class PasswordResetServiceConfig {
        @Bean
        public PasswordResetService passwordResetService(
                EmailSenderService emailSenderService,
                UserService<User, AppRole, UUID> userService,
                PasswordResetTokenRepository tokenRepository,
                PasswordEncoder passwordEncoder,
                PasswordPolicyService passwordPolicyService,
                AuthProperties authProperties,
                Publisher eventPublisher,
                IdConverter<UUID> idConverter,
                CacheManager cacheManager
        ) {
            return new PasswordResetServiceImpl<>(
                    emailSenderService,
                    userService,
                    tokenRepository,
                    passwordEncoder,
                    passwordPolicyService,
                    authProperties,
                    eventPublisher,
                    idConverter,
                    cacheManager
            );
        }
    }

    @Configuration
    @ConditionalOnMissingBean(RoleService.class)
    static class RoleServiceConfig {
        @Bean
        public RoleService<User, AppRole, UUID> roleService(
                UserService<User, AppRole, UUID> userService,
                RoleMapper<AppRole> roleMapper,
                AuthProperties authProperties,
                Publisher eventPublisher,
                IdConverter<UUID> idConverter,
                CacheHelper<User, AppRole, UUID> cacheHelper
        ) {
            return new RoleServiceImpl<>(userService, roleMapper, authProperties, eventPublisher, idConverter, cacheHelper);
        }
    }
}
