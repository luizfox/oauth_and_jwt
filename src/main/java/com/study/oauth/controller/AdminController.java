package com.study.oauth.controller;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Admin-only endpoints — require the "admin" role.
 *
 * Access control is enforced at TWO levels:
 *
 * 1. URL-LEVEL (in SecurityConfig):
 *    .requestMatchers("/api/admin/**").hasRole("admin")
 *    → Spring checks if the Authentication has GrantedAuthority "ROLE_admin"
 *
 * 2. METHOD-LEVEL (via @PreAuthorize — could be added here too):
 *    @PreAuthorize("hasRole('admin')")
 *    → Same check but at the method level, useful for shared controllers
 *
 * If the user doesn't have the required role, Spring returns 403 Forbidden
 * (not 401 — the user IS authenticated, they just lack authorization).
 *
 * 401 Unauthorized = "Who are you?" (no/invalid token)
 * 403 Forbidden    = "I know who you are, but you can't do this" (insufficient roles)
 *
 * TEST IT:
 *   # Alice has only "user" role → 403
 *   curl http://localhost:8080/api/admin -H "Authorization: Bearer $ALICE_TOKEN"
 *
 *   # Bob has "admin" role → 200
 *   curl http://localhost:8080/api/admin -H "Authorization: Bearer $BOB_TOKEN"
 */
@RestController
@RequestMapping("/api/admin")
public class AdminController {

    @GetMapping
    public Map<String, Object> adminEndpoint(
            JwtAuthenticationToken authentication,
            @AuthenticationPrincipal Jwt jwt) {

        // JwtAuthenticationToken gives access to the full Spring Security context,
        // including the mapped authorities (roles).
        var authorities = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();

        return Map.of(
                "message", "Welcome to the ADMIN area!",
                "user", jwt.getClaimAsString("preferred_username"),
                "authorities", authorities,
                "explanation", """
                        You can access this because your JWT contains the 'admin' role.
                        The SecurityConfig maps JWT roles to Spring Security GrantedAuthority objects.
                        hasRole('admin') checks for GrantedAuthority 'ROLE_admin'.
                        """
        );
    }
}
