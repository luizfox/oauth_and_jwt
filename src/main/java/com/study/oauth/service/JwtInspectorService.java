package com.study.oauth.service;

import com.study.oauth.dto.TokenInfo;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Service that decodes and explains JWT parts for educational purposes.
 *
 * HOW JWT VALIDATION WORKS in this application:
 *
 * 1. Client sends: Authorization: Bearer eyJhbGciOiJSUzI1NiIs...
 *
 * 2. Spring Security's BearerTokenAuthenticationFilter intercepts the request
 *
 * 3. The JwtDecoder (auto-configured from issuer-uri) does:
 *    a. Splits the token into header.payload.signature
 *    b. Base64-decodes the header to find the "kid" (Key ID) and "alg" (algorithm)
 *    c. Fetches the matching public key from Keycloak's JWKS endpoint:
 *       GET http://localhost:8180/realms/study-realm/protocol/openid-connect/certs
 *    d. Verifies the signature using that public key
 *    e. Checks standard claims: exp (not expired), iss (correct issuer), etc.
 *
 * 4. If valid, creates a Jwt object with all claims accessible
 *
 * 5. The JwtAuthenticationConverter (from SecurityConfig) converts it to
 *    an Authentication object with the correct roles/authorities
 *
 * NOTE: RS256 (RSA + SHA-256) is an ASYMMETRIC algorithm:
 * - Keycloak signs tokens with its PRIVATE key
 * - Our app verifies tokens with Keycloak's PUBLIC key (from JWKS)
 * - This means our app NEVER needs Keycloak's private key!
 */
@Service
public class JwtInspectorService {

    private static final DateTimeFormatter FORMATTER =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z")
                    .withZone(ZoneId.systemDefault());

    /**
     * Inspects a validated JWT and returns a human-readable breakdown.
     * By the time this method is called, Spring Security has ALREADY validated the token.
     */
    @SuppressWarnings("unchecked")
    public TokenInfo inspect(Jwt jwt) {
        // Extract header info
        String algorithm = jwt.getHeaders().getOrDefault("alg", "unknown").toString();
        String tokenType = jwt.getHeaders().getOrDefault("typ", "unknown").toString();
        String keyId = jwt.getHeaders().getOrDefault("kid", "unknown").toString();

        // Extract roles from custom claim or realm_access
        List<String> roles = jwt.getClaimAsStringList("roles");
        if (roles == null || roles.isEmpty()) {
            Map<String, Object> realmAccess = jwt.getClaimAsMap("realm_access");
            if (realmAccess != null && realmAccess.containsKey("roles")) {
                roles = (List<String>) realmAccess.get("roles");
            }
        }
        if (roles == null) {
            roles = Collections.emptyList();
        }

        // Format timestamps for readability
        String issuedAt = formatInstant(jwt.getIssuedAt());
        String expiresAt = formatInstant(jwt.getExpiresAt());

        // Build educational explanation
        String explanation = buildExplanation(algorithm, jwt.getIssuer().toString(), roles);

        return new TokenInfo(
                algorithm,
                tokenType,
                keyId,
                jwt.getSubject(),
                jwt.getIssuer().toString(),
                jwt.getAudience(),
                issuedAt,
                expiresAt,
                jwt.getClaimAsString("preferred_username"),
                jwt.getClaimAsString("email"),
                roles,
                Map.copyOf(jwt.getHeaders()),
                Map.copyOf(jwt.getClaims()),
                explanation
        );
    }

    private String formatInstant(Instant instant) {
        return instant != null ? FORMATTER.format(instant) : "N/A";
    }

    private String buildExplanation(String algorithm, String issuer, List<String> roles) {
        return """
                === JWT BREAKDOWN ===

                This token was signed using %s (asymmetric RSA signature).
                The Authorization Server (%s) signed it with its PRIVATE key.
                Our Resource Server verified it using the PUBLIC key from the JWKS endpoint.

                Your roles are: %s
                These were extracted from the 'roles' claim and mapped to Spring Security authorities.
                For example, role 'admin' becomes GrantedAuthority 'ROLE_admin'.

                The token is SELF-CONTAINED: all the information needed to authorize the request
                is embedded in the token itself. No database lookup is needed!
                """.formatted(algorithm, issuer, roles);
    }
}
