package com.ricardo.auth.security;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * A01 evidence (agentic-assurance, Gate 02): every mapped endpoint that is not in
 * SecurityConfig.PUBLIC_ENDPOINTS denies anonymous callers, and unmapped paths are denied by default.
 * Adapted from Boot 4 preset import to Spring Boot 3.5.11 ({@code AutoConfigureMockMvc}) with {@code test} profile.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AccessControlTest {

    @Autowired
    MockMvc mvc;

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    RequestMappingHandlerMapping mapping;

    Set<String> endpoints() {
        Set<String> endpoints = new TreeSet<>();
        for (RequestMappingInfo info : mapping.getHandlerMethods().keySet()) {
            Set<RequestMethod> methods = info.getMethodsCondition().getMethods();
            for (String pattern : info.getPatternValues()) {
                if ("/error".equals(pattern)) {
                    continue;
                }
                if (methods.isEmpty()) {
                    endpoints.add("GET " + pattern);
                }
                for (RequestMethod method : methods) {
                    endpoints.add(method.name() + " " + pattern);
                }
            }
        }
        return endpoints;
    }

    int anonymousStatus(String endpoint) throws Exception {
        String[] parts = endpoint.split(" ", 2);
        String url = parts[1].replaceAll("\\{[^}]+}", "1");
        return mvc.perform(request(HttpMethod.valueOf(parts[0]), url).contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andReturn().getResponse().getStatus();
    }

    @Test
    void everyNonPublicEndpointDeniesAnonymousCallers() throws Exception {
        List<String> exposed = new ArrayList<>();
        for (String endpoint : endpoints()) {
            if (SecurityConfig.PUBLIC_ENDPOINTS.contains(endpoint)) {
                continue;
            }
            int status = anonymousStatus(endpoint);
            if (status != 401 && status != 403) {
                exposed.add(endpoint + " -> " + status);
            }
        }
        assertTrue(exposed.isEmpty(), "endpoints answer anonymous callers (require authentication or review them "
                + "into SecurityConfig.PUBLIC_ENDPOINTS): " + exposed);
    }

    @Test
    void unmappedPathsAreDeniedByDefault() throws Exception {
        for (String endpoint : List.of("GET /assurance-unmapped", "POST /assurance-unmapped")) {
            int status = anonymousStatus(endpoint);
            assertTrue(status == 401 || status == 403, endpoint + " answered " + status + ": access is not deny-by-default");
        }
    }

    @Test
    void publicListNamesRealEndpoints() {
        Set<String> stale = new TreeSet<>(SecurityConfig.PUBLIC_ENDPOINTS);
        stale.removeAll(endpoints());
        assertTrue(stale.isEmpty(), "PUBLIC_ENDPOINTS lists endpoints that no longer exist: " + stale);
    }
}
