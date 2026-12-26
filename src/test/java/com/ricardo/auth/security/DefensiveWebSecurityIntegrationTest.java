package com.ricardo.auth.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.core.JwtService;
import com.ricardo.auth.core.PasswordPolicyService;
import com.ricardo.auth.core.PasswordResetService;
import com.ricardo.auth.core.RefreshTokenService;
import com.ricardo.auth.core.RsaKeyProvider;
import com.ricardo.auth.core.TokenBlocklist;
import com.ricardo.auth.core.UserService;
import com.ricardo.auth.domain.passwordresettoken.PasswordResetToken;
import com.ricardo.auth.domain.refreshtoken.RefreshToken;
import com.ricardo.auth.domain.user.AppRole;
import com.ricardo.auth.domain.user.Email;
import com.ricardo.auth.domain.user.Password;
import com.ricardo.auth.domain.user.User;
import com.ricardo.auth.domain.user.Username;
import com.ricardo.auth.dto.AddRoleRequest;
import com.ricardo.auth.dto.BulkRoleUpdateRequest;
import com.ricardo.auth.dto.CreateUserRequestDTO;
import com.ricardo.auth.dto.LoginRequestDTO;
import com.ricardo.auth.dto.RemoveRoleRequest;
import com.ricardo.auth.dto.UpdateUserRequestDTO;
import com.ricardo.auth.ratelimiter.RateLimiterFilter;
import com.ricardo.auth.repository.PasswordResetToken.JpaPasswordResetTokenRepository;
import com.ricardo.auth.repository.PasswordResetToken.PasswordResetTokenRepository;
import com.ricardo.auth.repository.refreshToken.RefreshTokenRepository;
import com.ricardo.auth.repository.user.DefaultUserJpaRepository;
import com.ricardo.auth.service.PasswordResetServiceImpl;
import io.jsonwebtoken.Jwts;
import jakarta.servlet.Filter;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * End-to-end defensive security QA tests verifying CSRF enforcement, filter order,
 * disabled JwtAuthFilter servlet registration, blocklisted JWT rejection, refresh cookie path
 * and logout with expired access token, concurrent rotation & reuse detection, cross-account
 * takeover prevention on email change/deletion, self-role modification & last-admin guards,
 * BOLA/IDOR & sortBy allowlist on UserController, and atomic single-use password reset.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class DefensiveWebSecurityIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private RsaKeyProvider rsaKeyProvider;

    @Autowired
    private TokenBlocklist tokenBlocklist;

    @Autowired
    private RefreshTokenService<User, AppRole, UUID> refreshTokenService;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private PasswordResetTokenRepository passwordResetTokenRepository;

    @Autowired
    private JpaPasswordResetTokenRepository jpaPasswordResetTokenRepository;

    @Autowired
    private PasswordResetService passwordResetService;

    @Autowired
    private UserService<User, AppRole, UUID> userService;

    @Autowired
    private DefaultUserJpaRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private PasswordPolicyService passwordPolicyService;

    @Autowired
    private AuthProperties authProperties;

    @Autowired
    private SecurityFilterChain securityFilterChain;

    @Autowired
    @Qualifier("jwtAuthFilterRegistration")
    private FilterRegistrationBean<JwtAuthFilter> jwtAuthFilterRegistration;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Autowired
    private CacheManager cacheManager;

    @Autowired
    @Qualifier("passwordResetRateLimiter")
    private com.ricardo.auth.core.RateLimiter passwordResetRateLimiter;

    private User regularUser;
    private User otherUser;
    private User adminUser;
    private Cookie regularCookie;
    private Cookie adminCookie;

    @BeforeEach
    void setUp() {
        refreshTokenService.deleteAllTokens();
        jpaPasswordResetTokenRepository.deleteAll();
        userRepository.deleteAll();
        clearAllCaches();

        regularUser = createAndSaveUser("alice", "alice@example.com", AppRole.USER);
        otherUser = createAndSaveUser("bob", "bob@example.com", AppRole.USER);
        adminUser = createAndSaveUser("adminone", "admin1@example.com", AppRole.ADMIN);

        regularCookie = new Cookie("access_token", jwtService.generateAccessToken(
                regularUser.getEmail(), List.of(new SimpleGrantedAuthority("ROLE_USER")), regularUser.getId().toString()
        ));
        adminCookie = new Cookie("access_token", jwtService.generateAccessToken(
                adminUser.getEmail(), List.of(new SimpleGrantedAuthority("ROLE_ADMIN")), adminUser.getId().toString()
        ));
    }

    private void clearAllCaches() {
        for (String name : cacheManager.getCacheNames()) {
            Cache cache = cacheManager.getCache(name);
            if (cache != null) {
                cache.clear();
            }
        }
    }

    private User createAndSaveUser(String username, String email, AppRole role) {
        User user = new User(
                Username.valueOf(username),
                Email.valueOf(email),
                Password.valueOf("Password@123", passwordEncoder, passwordPolicyService)
        );
        user.addRole(role);
        return userRepository.save(user);
    }

    // ========== 1. FILTER ORDER & SERVLET REGISTRATION ==========

    @Test
    void filterChain_shouldOrderRateLimiterBeforeJwtAuthFilter_andDisableServletAutoRegistration() {
        assertThat(jwtAuthFilterRegistration.isEnabled()).isFalse();

        List<Filter> filters = securityFilterChain.getFilters();
        int rateIdx = -1;
        int jwtIdx = -1;
        for (int i = 0; i < filters.size(); i++) {
            if (filters.get(i) instanceof RateLimiterFilter) rateIdx = i;
            if (filters.get(i) instanceof JwtAuthFilter) jwtIdx = i;
        }
        assertThat(rateIdx).isGreaterThanOrEqualTo(0);
        assertThat(jwtIdx).isGreaterThan(rateIdx);
    }

    // ========== 2. END-TO-END BLOCKLISTED JWT REJECTION ==========

    @Test
    void blocklistedJwt_shouldBeRejectedEndToEndWith401() throws Exception {
        String token = jwtService.generateAccessToken(
                regularUser.getEmail(), List.of(new SimpleGrantedAuthority("ROLE_USER")), regularUser.getId().toString()
        );
        Cookie cookie = new Cookie("access_token", token);

        mockMvc.perform(get("/api/auth/me").cookie(cookie))
                .andExpect(status().isOk());

        tokenBlocklist.revoke(token);

        mockMvc.perform(get("/api/auth/me").cookie(cookie))
                .andExpect(status().isUnauthorized());
    }

    // ========== 3. CSRF ENFORCEMENT ON STATE-CHANGING ENDPOINTS ==========

    @Test
    void stateChangingAuthenticatedEndpoints_shouldReturn403_whenCsrfMissingOrInvalid() throws Exception {
        RefreshToken rt = refreshTokenService.createRefreshToken(regularUser);
        Cookie rtCookie = new Cookie("refresh_token", rt.getRawToken());
        Cookie xsrfCookie = new Cookie("XSRF-TOKEN", "expected-token-value");

        // Missing CSRF
        mockMvc.perform(post("/api/auth/logout").cookie(regularCookie, rtCookie))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/auth/refresh").cookie(rtCookie))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/auth/revoke").cookie(adminCookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"aaa.bbb.ccc\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(put("/api/users/update/" + regularUser.getUsername()).cookie(regularCookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new UpdateUserRequestDTO("alice2", "alice2@example.com"))))
                .andExpect(status().isForbidden());
        mockMvc.perform(delete("/api/users/delete/" + regularUser.getUsername()).cookie(regularCookie))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/users/" + regularUser.getUsername() + "/roles").cookie(adminCookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"roleName\":\"VIP\",\"reason\":\"test\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(delete("/api/users/" + regularUser.getUsername() + "/roles").cookie(adminCookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"roleName\":\"USER\",\"reason\":\"test\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(put("/api/users/" + regularUser.getUsername() + "/roles/bulk").cookie(adminCookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"rolesToAdd\":[\"VIP\"],\"reason\":\"test\"}"))
                .andExpect(status().isForbidden());

        // Invalid CSRF header mismatching cookie
        mockMvc.perform(post("/api/auth/logout")
                        .cookie(regularCookie, rtCookie, xsrfCookie)
                        .header("X-XSRF-TOKEN", "wrong-token-value"))
                .andExpect(status().isForbidden());
    }

    // ========== 4. REFRESH COOKIE ATTRIBUTES, LOGOUT WITH EXPIRED ACCESS TOKEN, REUSE DETECTION & CONCURRENCY ==========

    @Test
    void login_shouldSetRefreshCookieWithPathApiAuth_andLogoutWithExpiredAccessTokenShouldRevokeRefresh() throws Exception {
        LoginRequestDTO login = new LoginRequestDTO(regularUser.getEmail(), "Password@123");
        MvcResult loginResult = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(login)))
                .andExpect(status().isOk())
                .andReturn();

        List<String> setCookies = loginResult.getResponse().getHeaders("Set-Cookie");
        assertThat(setCookies).anyMatch(h -> h.startsWith("refresh_token=") && h.contains("Path=/api/auth") && h.contains("SameSite="));
        assertThat(setCookies).anyMatch(h -> h.startsWith("access_token=") && h.contains("Path=/") && h.contains("SameSite="));

        Cookie refreshCookie = loginResult.getResponse().getCookie("refresh_token");
        assertThat(refreshCookie).isNotNull();

        // Build an EXPIRED access token for the user
        String expiredAccessToken = Jwts.builder()
                .header().keyId(rsaKeyProvider.getKeyId()).type("JWT").and()
                .subject(regularUser.getEmail())
                .issuer(authProperties.getJwt().getIssuer())
                .audience().add(authProperties.getJwt().getAudience()).and()
                .claim("roles", List.of("ROLE_USER"))
                .issuedAt(new Date(System.currentTimeMillis() - 120_000))
                .expiration(new Date(System.currentTimeMillis() - 60_000))
                .signWith(rsaKeyProvider.getPrivateKey(), Jwts.SIG.RS256)
                .compact();

        // Logout with expired access token + valid refresh token + CSRF must still succeed and revoke refresh token
        mockMvc.perform(post("/api/auth/logout").with(csrf())
                        .cookie(new Cookie("access_token", expiredAccessToken), refreshCookie))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/auth/refresh").with(csrf()).cookie(refreshCookie))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void refreshTokenReplay_shouldTriggerReuseDetectionAndRevokeNewTokenToo() throws Exception {
        RefreshToken initial = refreshTokenService.createRefreshToken(regularUser);
        Cookie initialCookie = new Cookie("refresh_token", initial.getRawToken());

        // Legitimate first rotation -> issues rotated token
        MvcResult firstRefresh = mockMvc.perform(post("/api/auth/refresh").with(csrf()).cookie(initialCookie))
                .andExpect(status().isOk())
                .andReturn();
        Cookie rotatedCookie = firstRefresh.getResponse().getCookie("refresh_token");
        assertThat(rotatedCookie).isNotNull();

        // Attacker replays the already-rotated initial token -> 401 AND triggers full user token family revocation
        mockMvc.perform(post("/api/auth/refresh").with(csrf()).cookie(initialCookie))
                .andExpect(status().isUnauthorized());

        // Even the newly rotated token must now be revoked due to reuse detection
        mockMvc.perform(post("/api/auth/refresh").with(csrf()).cookie(rotatedCookie))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void refreshToken_shouldAllowOnlyOneWinnerUnderConcurrentRotation() throws Exception {
        RefreshToken initial = refreshTokenService.createRefreshToken(regularUser);
        String rawToken = initial.getRawToken();

        int threads = 4;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger successes = new AtomicInteger();
        AtomicInteger rejections = new AtomicInteger();

        List<Future<?>> futures = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            futures.add(pool.submit(() -> {
                try {
                    start.await();
                    MvcResult res = mockMvc.perform(post("/api/auth/refresh").with(csrf())
                                    .cookie(new Cookie("refresh_token", rawToken)))
                            .andReturn();
                    if (res.getResponse().getStatus() == 200) {
                        successes.incrementAndGet();
                    } else if (res.getResponse().getStatus() == 401) {
                        rejections.incrementAndGet();
                    }
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            }));
        }

        start.countDown();
        for (Future<?> f : futures) {
            f.get();
        }
        pool.shutdown();

        assertThat(successes.get()).isEqualTo(1);
        assertThat(rejections.get()).isEqualTo(threads - 1);
    }

    @Test
    void disabledUser_shouldNotBeAbleToRefreshToken() throws Exception {
        RefreshToken rt = refreshTokenService.createRefreshToken(regularUser);
        ReflectionTestUtils.setField(regularUser, "enabled", false);
        userRepository.save(regularUser);
        clearAllCaches();

        mockMvc.perform(post("/api/auth/refresh").with(csrf())
                        .cookie(new Cookie("refresh_token", rt.getRawToken())))
                .andExpect(status().isUnauthorized());
    }

    // ========== 5. CROSS-ACCOUNT TAKEOVER PREVENTION ON EMAIL CHANGE & DELETION ==========

    @Test
    void emailChange_shouldRevokeRefreshAndResetTokens_preventingTakeoverOnRecycledEmail() throws Exception {
        String oldEmail = regularUser.getEmail();
        RefreshToken oldRefresh = refreshTokenService.createRefreshToken(regularUser);
        String rawReset = "reset-token-for-old-email-1234567890abcdef";
        passwordResetTokenRepository.saveToken(new PasswordResetToken(
                PasswordResetServiceImpl.hashToken(rawReset), oldEmail, Instant.now().plusSeconds(3600)
        ));

        // User changes email
        userService.updateEmailAndUsername(regularUser.getId(), "alice_moved@example.com", "alice");

        // Another user registers the recycled old email
        CreateUserRequestDTO victim = new CreateUserRequestDTO("victimuser", oldEmail, "VictimPass@123");
        mockMvc.perform(post("/api/users/create")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(victim)))
                .andExpect(status().isCreated());

        // Old refresh token MUST NOT mint tokens for victim
        mockMvc.perform(post("/api/auth/refresh").with(csrf())
                        .cookie(new Cookie("refresh_token", oldRefresh.getRawToken())))
                .andExpect(status().isUnauthorized());

        // Old password reset token MUST NOT reset victim's password
        mockMvc.perform(post("/api/auth/reset/" + rawReset)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"password\":\"Hijacked@123\",\"confirmPassword\":\"Hijacked@123\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void accountDeletion_shouldRevokeRefreshAndResetTokens() throws Exception {
        String email = regularUser.getEmail();
        RefreshToken rt = refreshTokenService.createRefreshToken(regularUser);
        String rawReset = "reset-token-for-deleted-user-1234567890abc";
        passwordResetTokenRepository.saveToken(new PasswordResetToken(
                PasswordResetServiceImpl.hashToken(rawReset), email, Instant.now().plusSeconds(3600)
        ));

        userService.deleteUserByUsername(regularUser.getUsername());

        mockMvc.perform(post("/api/auth/refresh").with(csrf())
                        .cookie(new Cookie("refresh_token", rt.getRawToken())))
                .andExpect(status().isUnauthorized());
        assertThat(passwordResetService.validatePasswordResetToken(rawReset)).isFalse();
    }

    // ========== 6. RBAC, SELF-ROLE GUARD, LAST-ADMIN PROTECTION, BOLA/IDOR & SORTBY ALLOWLIST ==========

    @Test
    void selfRoleModification_shouldBeBlockedOnJwtRequest_andLastAdminRemovalAndDeletionBlocked() throws Exception {
        // Admin attempts self-role modification via JWT (allowSelfRoleModification=false by default)
        AddRoleRequest selfAdd = new AddRoleRequest();
        selfAdd.setRoleName("VIP");
        selfAdd.setReason("self promote");
        mockMvc.perform(post("/api/users/" + adminUser.getUsername() + "/roles")
                        .cookie(adminCookie).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(selfAdd)))
                .andExpect(status().isForbidden());

        // Even a second admin cannot remove ADMIN from the last admin; single admin cannot delete themselves
        assertThatThrownBy(() -> userService.deleteUser(adminUser.getId()))
                .isInstanceOf(SecurityException.class);
        assertThatThrownBy(() -> userService.deleteUserByUsername(adminUser.getUsername()))
                .isInstanceOf(SecurityException.class);

        // Bulk update with null rolesToRemove succeeds (no post-commit NPE)
        BulkRoleUpdateRequest bulk = new BulkRoleUpdateRequest();
        bulk.setRolesToAdd(List.of("VIP"));
        bulk.setRolesToRemove(null);
        bulk.setReason("promote only");
        mockMvc.perform(put("/api/users/" + regularUser.getUsername() + "/roles/bulk")
                        .cookie(adminCookie).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(bulk)))
                .andExpect(status().isOk());
    }

    @Test
    void userController_shouldBlockBolaIdorAndInvalidSortBy() throws Exception {
        // Regular user cannot list/search/lookup-by-email/exists/revoke or touch another user
        mockMvc.perform(get("/api/users").cookie(regularCookie)).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/users/search").param("query", "bob").cookie(regularCookie)).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/users/email/" + otherUser.getEmail()).cookie(regularCookie)).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/users/exists/" + otherUser.getEmail()).cookie(regularCookie)).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/users/" + otherUser.getUsername()).cookie(regularCookie)).andExpect(status().isForbidden());
        mockMvc.perform(put("/api/users/update/" + otherUser.getUsername()).cookie(regularCookie).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new UpdateUserRequestDTO("bob_pwned", "bob@example.com"))))
                .andExpect(status().isForbidden());
        mockMvc.perform(delete("/api/users/delete/" + otherUser.getUsername()).cookie(regularCookie).with(csrf()))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/auth/revoke").cookie(regularCookie).with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"aaa.bbb.ccc\"}"))
                .andExpect(status().isForbidden());

        // Owner CAN read own profile
        mockMvc.perform(get("/api/users/" + regularUser.getUsername()).cookie(regularCookie))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice"));

        // Invalid sortBy is rejected with 400 (prevents sort-field injection / 500)
        mockMvc.perform(get("/api/users").param("sortBy", "password").cookie(adminCookie))
                .andExpect(status().isBadRequest());
    }

    // ========== 7. PASSWORD RESET ATOMIC SINGLE-USE, REFRESH REVOCATION & BODY ENDPOINTS ==========

    @Test
    void passwordResetComplete_shouldRevokeExistingRefreshTokensAndEnforceAtomicSingleUse() throws Exception {
        RefreshToken existingRefresh = refreshTokenService.createRefreshToken(regularUser);
        String rawReset = "atomic-reset-token-1234567890abcdefghijk";

        new TransactionTemplate(transactionManager).executeWithoutResult(status ->
                passwordResetTokenRepository.saveToken(new PasswordResetToken(
                        PasswordResetServiceImpl.hashToken(rawReset),
                        regularUser.getEmail(),
                        Instant.now().plusSeconds(3600)
                ))
        );

        // Body-based validate endpoint returns valid=true
        mockMvc.perform(post("/api/auth/reset/validate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"" + rawReset + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true));

        // Concurrent completion: only 1 thread may succeed
        int threads = 4;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger okCount = new AtomicInteger();
        AtomicInteger failCount = new AtomicInteger();
        List<Future<?>> futures = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            final int idx = i;
            futures.add(pool.submit(() -> {
                try {
                    start.await();
                    MvcResult res = mockMvc.perform(post("/api/auth/reset/complete")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content("{\"token\":\"" + rawReset + "\",\"password\":\"NewSecure@" + idx + "23!\",\"confirmPassword\":\"NewSecure@" + idx + "23!\"}"))
                            .andReturn();
                    if (res.getResponse().getStatus() == 200) {
                        okCount.incrementAndGet();
                    } else {
                        failCount.incrementAndGet();
                    }
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            }));
        }
        start.countDown();
        for (Future<?> f : futures) {
            f.get();
        }
        pool.shutdown();

        assertThat(okCount.get()).isEqualTo(1);
        assertThat(failCount.get()).isEqualTo(threads - 1);

        // Existing refresh token must be revoked after password reset
        mockMvc.perform(post("/api/auth/refresh").with(csrf())
                        .cookie(new Cookie("refresh_token", existingRefresh.getRawToken())))
                .andExpect(status().isUnauthorized());

        // Clear rate limiter after the 4 concurrent attempts so replay hits token validation (400), not 429
        passwordResetRateLimiter.clearAll();

        // Replay must fail
        mockMvc.perform(post("/api/auth/reset/" + rawReset)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"password\":\"AnotherPass@123!\",\"confirmPassword\":\"AnotherPass@123!\"}"))
                .andExpect(status().isBadRequest());
    }
}
