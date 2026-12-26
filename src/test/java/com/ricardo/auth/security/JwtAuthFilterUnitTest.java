package com.ricardo.auth.security;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.core.JwtService;
import com.ricardo.auth.core.ParsedJwt;
import com.ricardo.auth.core.TokenBlocklist;
import io.jsonwebtoken.MalformedJwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.io.IOException;
import java.util.Date;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.*;

class JwtAuthFilterUnitTest {

    private static final String TOKEN = "aaa.bbb.ccc";

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void doFilterInternal_shouldBypassPublicEndpoint() throws ServletException, IOException {
        JwtService jwtService = mock(JwtService.class);
        TokenBlocklist tokenBlocklist = mock(TokenBlocklist.class);
        JwtAuthFilter filter = newFilter(jwtService, tokenBlocklist, false, "/");

        MockHttpServletRequest request = request("/api/auth/login", null);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);

        filter.doFilterInternal(request, response, chain);

        verify(chain).doFilter(request, response);
        verifyNoInteractions(jwtService, tokenBlocklist);
    }

    @Test
    void doFilterInternal_shouldLeaveUnauthenticated_whenCookieMissing() throws ServletException, IOException {
        JwtAuthFilter filter = newFilter(mock(JwtService.class), mock(TokenBlocklist.class), false, "/");

        runFilterExpectingUnauthenticatedDelegation(filter, request("/api/private", null));
    }

    @Test
    void doFilterInternal_shouldNotAuthenticate_whenSecureCookieExpectedOnInsecureRequest() throws ServletException, IOException {
        JwtAuthFilter filter = newFilter(mock(JwtService.class), mock(TokenBlocklist.class), true, "/");

        MockHttpServletRequest request = request("/api/private", TOKEN);
        request.setSecure(false);
        runFilterExpectingUnauthenticatedDelegation(filter, request);
    }

    @Test
    void doFilterInternal_shouldIgnoreSpoofedForwardedProtoOnInsecureRequest() throws ServletException, IOException {
        JwtService jwtService = mock(JwtService.class);
        TokenBlocklist tokenBlocklist = mock(TokenBlocklist.class);
        JwtAuthFilter filter = newFilter(jwtService, tokenBlocklist, true, "/");

        MockHttpServletRequest request = request("/api/private", TOKEN);
        request.setSecure(false);
        request.addHeader("X-Forwarded-Proto", "https");
        request.addHeader("X-Forwarded-Scheme", "https");

        runFilterExpectingUnauthenticatedDelegation(filter, request);
        verifyNoInteractions(jwtService, tokenBlocklist);
    }

    @Test
    void doFilterInternal_shouldNotAuthenticate_whenCookiePathMismatch() throws ServletException, IOException {
        JwtAuthFilter filter = newFilter(mock(JwtService.class), mock(TokenBlocklist.class), false, "/api/auth");

        runFilterExpectingUnauthenticatedDelegation(filter, request("/api/auth-evil", TOKEN));
        runFilterExpectingUnauthenticatedDelegation(filter, request("/api/private", TOKEN));
    }

    @Test
    void doFilterInternal_shouldNotAuthenticate_whenTokenFormatInvalid() throws ServletException, IOException {
        JwtService jwtService = mock(JwtService.class);
        TokenBlocklist tokenBlocklist = mock(TokenBlocklist.class);
        JwtAuthFilter filter = newFilter(jwtService, tokenBlocklist, false, "/");

        runFilterExpectingUnauthenticatedDelegation(filter, request("/api/private", "invalid-token"));
        verifyNoInteractions(jwtService, tokenBlocklist);
    }

    @Test
    void doFilterInternal_shouldNotAuthenticate_whenTokenRevoked() throws ServletException, IOException {
        JwtService jwtService = mock(JwtService.class);
        TokenBlocklist tokenBlocklist = mock(TokenBlocklist.class);
        when(tokenBlocklist.isRevoked(TOKEN)).thenReturn(true);
        JwtAuthFilter filter = newFilter(jwtService, tokenBlocklist, false, "/");

        runFilterExpectingUnauthenticatedDelegation(filter, request("/api/private", TOKEN));
        verify(tokenBlocklist).isRevoked(TOKEN);
        verifyNoInteractions(jwtService);
    }

    @Test
    void doFilterInternal_shouldNotAuthenticate_whenJwtServiceSaysInvalid() throws ServletException, IOException {
        JwtService jwtService = mock(JwtService.class);
        TokenBlocklist tokenBlocklist = mock(TokenBlocklist.class);
        when(tokenBlocklist.isRevoked(TOKEN)).thenReturn(false);
        when(jwtService.parseAndValidate(TOKEN)).thenReturn(Optional.empty());
        JwtAuthFilter filter = newFilter(jwtService, tokenBlocklist, false, "/");

        runFilterExpectingUnauthenticatedDelegation(filter, request("/api/private", TOKEN));
        verify(jwtService, times(1)).parseAndValidate(TOKEN);
    }

    @Test
    void doFilterInternal_shouldNotAuthenticate_whenJwtParsingThrowsMalformed() throws ServletException, IOException {
        JwtService jwtService = mock(JwtService.class);
        TokenBlocklist tokenBlocklist = mock(TokenBlocklist.class);
        when(tokenBlocklist.isRevoked(TOKEN)).thenReturn(false);
        when(jwtService.parseAndValidate(TOKEN)).thenThrow(new MalformedJwtException("bad token"));
        JwtAuthFilter filter = newFilter(jwtService, tokenBlocklist, false, "/");

        runFilterExpectingUnauthenticatedDelegation(filter, request("/api/private", TOKEN));
    }

    @Test
    void doFilterInternal_shouldNotAuthenticate_whenSubjectMissing() throws ServletException, IOException {
        JwtService jwtService = mock(JwtService.class);
        TokenBlocklist tokenBlocklist = mock(TokenBlocklist.class);
        when(tokenBlocklist.isRevoked(TOKEN)).thenReturn(false);
        when(jwtService.parseAndValidate(TOKEN)).thenReturn(
                Optional.of(new ParsedJwt("  ", null, List.of("ROLE_USER"), new Date(System.currentTimeMillis() + 60_000)))
        );
        JwtAuthFilter filter = newFilter(jwtService, tokenBlocklist, false, "/");

        runFilterExpectingUnauthenticatedDelegation(filter, request("/api/private", TOKEN));
    }

    @Test
    void doFilterInternal_shouldAuthenticateWithEmptyRoles_whenRolesListEmpty() throws ServletException, IOException {
        JwtService jwtService = mock(JwtService.class);
        TokenBlocklist tokenBlocklist = mock(TokenBlocklist.class);
        when(tokenBlocklist.isRevoked(TOKEN)).thenReturn(false);
        when(jwtService.parseAndValidate(TOKEN)).thenReturn(
                Optional.of(new ParsedJwt("user@example.com", null, List.of(), new Date(System.currentTimeMillis() + 60_000)))
        );
        JwtAuthFilter filter = newFilter(jwtService, tokenBlocklist, false, "/");

        MockHttpServletRequest request = request("/api/private", TOKEN);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);

        filter.doFilterInternal(request, response, chain);

        verify(chain).doFilter(request, response);
        assertNotNull(SecurityContextHolder.getContext().getAuthentication());
        assertEquals("user@example.com", SecurityContextHolder.getContext().getAuthentication().getName());
        assertEquals(0, SecurityContextHolder.getContext().getAuthentication().getAuthorities().size());
    }

    @Test
    void doFilterInternal_shouldAuthenticateInSinglePass_whenTokenValid() throws ServletException, IOException {
        JwtService jwtService = mock(JwtService.class);
        TokenBlocklist tokenBlocklist = mock(TokenBlocklist.class);
        when(tokenBlocklist.isRevoked(TOKEN)).thenReturn(false);
        when(jwtService.parseAndValidate(TOKEN)).thenReturn(
                Optional.of(new ParsedJwt("user@example.com", "uid-1", List.of("ROLE_USER", "ROLE_ADMIN"), new Date(System.currentTimeMillis() + 60_000)))
        );
        JwtAuthFilter filter = newFilter(jwtService, tokenBlocklist, false, "/");

        MockHttpServletRequest request = request("/api/private", TOKEN);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);

        filter.doFilterInternal(request, response, chain);

        verify(chain).doFilter(request, response);
        verify(jwtService, times(1)).parseAndValidate(TOKEN);
        verifyNoMoreInteractions(jwtService);
        assertNotNull(SecurityContextHolder.getContext().getAuthentication());
        assertEquals("user@example.com", SecurityContextHolder.getContext().getAuthentication().getName());
    }

    @Test
    void doFilterInternal_shouldNotOverrideExistingAuthentication() throws ServletException, IOException {
        JwtService jwtService = mock(JwtService.class);
        TokenBlocklist tokenBlocklist = mock(TokenBlocklist.class);
        JwtAuthFilter filter = newFilter(jwtService, tokenBlocklist, false, "/");

        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("existing@example.com", null, List.of())
        );

        MockHttpServletRequest request = request("/api/private", TOKEN);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);

        filter.doFilterInternal(request, response, chain);

        verify(chain).doFilter(request, response);
        verifyNoInteractions(jwtService, tokenBlocklist);
        assertEquals("existing@example.com", SecurityContextHolder.getContext().getAuthentication().getName());
    }

    private JwtAuthFilter newFilter(JwtService jwtService, TokenBlocklist tokenBlocklist, boolean secureCookie, String path) {
        AuthProperties properties = new AuthProperties();
        properties.getCookies().getAccess().setSecure(secureCookie);
        properties.getCookies().getAccess().setPath(path);
        return new JwtAuthFilter(jwtService, tokenBlocklist, properties);
    }

    private MockHttpServletRequest request(String uri, String token) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRequestURI(uri);
        if (token != null) {
            request.setCookies(new Cookie("access_token", token));
        }
        return request;
    }

    private void runFilterExpectingUnauthenticatedDelegation(JwtAuthFilter filter, MockHttpServletRequest request)
            throws ServletException, IOException {
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);
        filter.doFilterInternal(request, response, chain);
        verify(chain).doFilter(request, response);
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }
}
