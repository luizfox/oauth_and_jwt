package com.study.oauth.controller;

import com.study.oauth.dto.TokenInfo;
import com.study.oauth.service.JwtInspectorService;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Protected endpoints — require a valid JWT in the Authorization header.
 *
 * To access these, you must include:
 *   Authorization: Bearer <your-jwt-token>
 *
 * If the token is missing, expired, or has an invalid signature,
 * Spring Security returns 401 Unauthorized.
 *
 * HOW IT WORKS:
 * 1. Spring Security's BearerTokenAuthenticationFilter extracts the token
 * 2. JwtDecoder validates signature + claims (exp, iss, etc.)
 * 3. JwtAuthenticationConverter maps claims to a Security Authentication object
 * 4. The @AuthenticationPrincipal Jwt parameter gives you direct access to the token
 */
@RestController
@RequestMapping("/api/protected")
public class ProtectedController {

    private final JwtInspectorService jwtInspector;

    public ProtectedController(JwtInspectorService jwtInspector) {
        this.jwtInspector = jwtInspector;
    }

    /**
     * Basic protected endpoint — any authenticated user can access.
     *
     * USAGE:
     *   # First get a token
     *   TOKEN=$(curl -s -X POST http://localhost:8080/api/public/token \
     *     -H "Content-Type: application/json" \
     *     -d '{"username": "alice", "password": "alice123"}' | jq -r .access_token)
     *
     *   # Then call the protected endpoint
     *   curl http://localhost:8080/api/protected -H "Authorization: Bearer $TOKEN"
     *
     * @param jwt The validated JWT — injected by Spring Security after successful validation.
     *            This is NOT raw parsing; by this point the token is already verified.
     */
    @GetMapping
    public Map<String, Object> protectedEndpoint(@AuthenticationPrincipal Jwt jwt) {
        return Map.of(
                "message", "You have accessed a PROTECTED endpoint!",
                "user", jwt.getClaimAsString("preferred_username"),
                "subject", jwt.getSubject(),
                "tokenExpiresAt", jwt.getExpiresAt().toString(),
                "hint", "Try /api/token-info to see the full decoded JWT, or /api/admin with bob's token"
        );
    }

    /**
     * Token introspection endpoint — shows the full decoded JWT.
     *
     * This is purely educational — it shows you exactly what's inside your JWT.
     * In production, you typically wouldn't expose this information.
     *
     * USAGE:
     *   curl http://localhost:8080/api/token-info -H "Authorization: Bearer $TOKEN"
     */
    @GetMapping("/token-info")
    public TokenInfo tokenInfo(@AuthenticationPrincipal Jwt jwt) {
        return jwtInspector.inspect(jwt);
    }
}
