package com.ricardo.auth.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ricardo.auth.core.PasswordPolicyService;
import com.ricardo.auth.core.RefreshTokenService;
import com.ricardo.auth.domain.refreshtoken.RefreshToken;
import com.ricardo.auth.domain.user.AppRole;
import com.ricardo.auth.domain.user.Email;
import com.ricardo.auth.domain.user.Password;
import com.ricardo.auth.domain.user.User;
import com.ricardo.auth.domain.user.Username;
import com.ricardo.auth.repository.user.DefaultUserJpaRepository;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Isolated integration test verifying the real CookieCsrfTokenRepository round-trip
 * without contamination from Spring Security Test's {@code .with(csrf())} post-processor.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DirtiesContext(classMode = DirtiesContext.ClassMode.BEFORE_CLASS)
class CsrfCookieRoundTripIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private CsrfTokenRepository csrfTokenRepository;

    @Autowired
    private RefreshTokenService<User, AppRole, UUID> refreshTokenService;

    @Autowired
    private DefaultUserJpaRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private PasswordPolicyService passwordPolicyService;

    @Autowired
    private CacheManager cacheManager;

    private User testUser;

    @BeforeEach
    void setUp() {
        refreshTokenService.deleteAllTokens();
        userRepository.deleteAll();
        for (String name : cacheManager.getCacheNames()) {
            Cache cache = cacheManager.getCache(name);
            if (cache != null) cache.clear();
        }
        testUser = new User(
                Username.valueOf("csrfuser"),
                Email.valueOf("csrfuser@example.com"),
                Password.valueOf("Password@123", passwordEncoder, passwordPolicyService)
        );
        testUser.addRole(AppRole.USER);
        testUser = userRepository.save(testUser);
    }

    @Test
    void csrfTokenEndpoint_shouldIssueXsrfCookieAndAllowValidRoundTrip_whileRejectingMismatch() throws Exception {
        assertThat(csrfTokenRepository).isInstanceOf(CookieCsrfTokenRepository.class);

        MvcResult csrfResult = mockMvc.perform(get("/api/csrf-token"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.headerName").value("X-XSRF-TOKEN"))
                .andReturn();

        String csrfToken = objectMapper.readTree(csrfResult.getResponse().getContentAsString()).get("token").asText();
        Cookie xsrfCookie = csrfResult.getResponse().getCookie("XSRF-TOKEN");
        if (xsrfCookie == null) {
            String setCookie = csrfResult.getResponse().getHeaders("Set-Cookie").stream()
                    .filter(h -> h.startsWith("XSRF-TOKEN="))
                    .findFirst()
                    .orElse(null);
            assertThat(setCookie).isNotNull();
            String cookieVal = setCookie.substring("XSRF-TOKEN=".length()).split(";", 2)[0];
            xsrfCookie = new Cookie("XSRF-TOKEN", cookieVal);
        }

        RefreshToken rt = refreshTokenService.createRefreshToken(testUser);
        Cookie rtCookie = new Cookie("refresh_token", rt.getRawToken());

        // Mismatched header rejected with 403
        mockMvc.perform(post("/api/auth/refresh")
                        .cookie(rtCookie, xsrfCookie)
                        .header("X-XSRF-TOKEN", "forged-token"))
                .andExpect(status().isForbidden());

        // Valid XSRF-TOKEN cookie + X-XSRF-TOKEN header succeeds
        mockMvc.perform(post("/api/auth/refresh")
                        .cookie(rtCookie, xsrfCookie)
                        .header("X-XSRF-TOKEN", csrfToken))
                .andExpect(status().isOk());
    }
}
