package com.ricardo.auth.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

/**
 * A02 evidence (agentic-assurance, Gate 02): security headers on every response, cross-site subresources refused.
 * Adapted from Boot 4 preset import to Spring Boot 3.5.11 ({@code AutoConfigureMockMvc}) with {@code test} profile.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityHeadersTest {

    @Autowired
    MockMvc mvc;

    @Test
    void responsesCarrySecurityHeaders() throws Exception {
        for (String path : new String[] {"/api/csrf-token", "/assurance-unmapped"}) {
            MockHttpServletResponse response = mvc.perform(get(path)).andReturn().getResponse();
            assertEquals("nosniff", response.getHeader("X-Content-Type-Options"), path);
            assertEquals("DENY", response.getHeader("X-Frame-Options"), path);
            assertEquals("same-origin", response.getHeader("Cross-Origin-Resource-Policy"), path);
            String csp = response.getHeader("Content-Security-Policy");
            assertTrue(csp != null && csp.contains("frame-ancestors 'none'"), path + " CSP: " + csp);
        }
    }

    @Test
    void crossSiteSubresourceRequestsAreRefused() throws Exception {
        int cross = mvc.perform(get("/api/csrf-token").header("Sec-Fetch-Site", "cross-site").header("Sec-Fetch-Mode", "no-cors")
                .header("Sec-Fetch-Dest", "script")).andReturn().getResponse().getStatus();
        int same = mvc.perform(get("/api/csrf-token").header("Sec-Fetch-Site", "same-origin").header("Sec-Fetch-Mode", "cors")
                .header("Sec-Fetch-Dest", "empty")).andReturn().getResponse().getStatus();
        assertEquals(403, cross);
        assertNotEquals(403, same);
    }
}
