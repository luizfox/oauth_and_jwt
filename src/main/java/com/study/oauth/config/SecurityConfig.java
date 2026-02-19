package com.study.oauth.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;

import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Security Configuration — The heart of OAuth2 Resource Server setup.
 *
 * KEY CONCEPTS:
 *
 * 1. RESOURCE SERVER: This application acts as a Resource Server. It does NOT issue tokens.
 *    It only VALIDATES tokens issued by Keycloak (the Authorization Server).
 *
 * 2. STATELESS SESSIONS: Since JWTs are self-contained (they carry all the info needed),
 *    we don't need server-side sessions. Each request is authenticated independently via its JWT.
 *
 * 3. JWT VALIDATION: Spring Security automatically:
 *    - Fetches the public keys from Keycloak's JWKS endpoint
 *    - Validates the token signature (ensures it wasn't tampered with)
 *    - Checks the token expiration (exp claim)
 *    - Verifies the issuer (iss claim) matches our configured issuer-uri
 *
 * 4. ROLE EXTRACTION: Keycloak puts roles in a custom "roles" claim in the JWT.
 *    We configure a custom JwtAuthenticationConverter to extract these into
 *    Spring Security GrantedAuthority objects (prefixed with ROLE_).
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity // Enables @PreAuthorize, @Secured annotations on methods
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            // Disable CSRF — not needed for stateless REST APIs using JWT.
            // CSRF protection is for session-based auth where the browser automatically
            // sends cookies. With Bearer tokens, the client must explicitly attach the token.
            .csrf(csrf -> csrf.disable())

            // Make the session stateless — no session cookies, no JSESSIONID.
            // Every request must carry its own JWT for authentication.
            .sessionManagement(session -> session
                .sessionCreationPolicy(SessionCreationPolicy.STATELESS))

            // Define authorization rules for endpoints
            .authorizeHttpRequests(auth -> auth
                // Public endpoints — no authentication required
                .requestMatchers("/api/public/**").permitAll()

                // Admin endpoints — require the "admin" role
                .requestMatchers("/api/admin/**").hasRole("admin")

                // All other endpoints — require authentication (any valid JWT)
                .anyRequest().authenticated()
            )

            // Configure this app as an OAuth2 Resource Server that validates JWTs.
            // Spring Security will:
            // 1. Extract the Bearer token from the Authorization header
            // 2. Validate the JWT signature using keys from Keycloak's JWKS endpoint
            // 3. Check expiration, issuer, etc.
            // 4. Convert JWT claims into a Spring Security Authentication object
            .oauth2ResourceServer(oauth2 -> oauth2
                .jwt(jwt -> jwt
                    .jwtAuthenticationConverter(jwtAuthenticationConverter())));

        return http.build();
    }

    /**
     * Custom JWT Authentication Converter.
     *
     * By default, Spring Security looks for roles in the "scope" or "scp" claim.
     * Keycloak uses a custom "roles" claim (configured in our realm export).
     * This converter tells Spring Security where to find the roles and how to
     * map them to GrantedAuthority objects.
     */
    @Bean
    public JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(new KeycloakRoleConverter());
        return converter;
    }

    /**
     * Extracts realm roles from the JWT and converts them to Spring Security authorities.
     *
     * JWT ANATOMY (relevant part):
     * {
     *   "roles": ["user", "admin"],          // <-- our custom claim from the protocol mapper
     *   "realm_access": {                     // <-- Keycloak's default structure
     *     "roles": ["user", "admin"]
     *   }
     * }
     *
     * We check both locations for maximum compatibility.
     */
    static class KeycloakRoleConverter implements Converter<Jwt, Collection<GrantedAuthority>> {

        @Override
        @SuppressWarnings("unchecked")
        public Collection<GrantedAuthority> convert(Jwt jwt) {
            // First try the custom "roles" claim (from our protocol mapper)
            List<String> roles = jwt.getClaimAsStringList("roles");

            // Fallback: try Keycloak's default realm_access.roles structure
            if (roles == null || roles.isEmpty()) {
                var realmAccess = jwt.getClaimAsMap("realm_access");
                if (realmAccess != null && realmAccess.containsKey("roles")) {
                    roles = (List<String>) realmAccess.get("roles");
                }
            }

            if (roles == null) {
                return Collections.emptyList();
            }

            // Convert each role string to a GrantedAuthority with ROLE_ prefix.
            // Spring Security's hasRole("admin") checks for authority "ROLE_admin".
            return roles.stream()
                    .map(role -> new SimpleGrantedAuthority("ROLE_" + role))
                    .collect(Collectors.toList());
        }
    }
}
