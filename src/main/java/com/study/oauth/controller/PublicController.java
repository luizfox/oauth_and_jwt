package com.study.oauth.controller;

import com.study.oauth.client.TokenClient;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Public endpoints — accessible without any authentication.
 *
 * These endpoints are configured in SecurityConfig with:
 *   .requestMatchers("/api/public/**").permitAll()
 *
 * This means Spring Security will NOT check for a JWT on these endpoints.
 * Useful for: health checks, login pages, public API documentation, etc.
 */
@RestController
@RequestMapping("/api/public")
public class PublicController {

    private final TokenClient tokenClient;

    public PublicController(TokenClient tokenClient) {
        this.tokenClient = tokenClient;
    }

    /**
     * Simple health check — no auth needed.
     */
    @GetMapping
    public Map<String, String> hello() {
        return Map.of(
                "message", "This is a PUBLIC endpoint — no authentication required!",
                "hint", "Try getting a token via POST /api/public/token and then calling /api/protected"
        );
    }

    /**
     * Get a token using Resource Owner Password Grant.
     *
     * USAGE:
     *   curl -X POST http://localhost:8080/api/public/token \
     *     -H "Content-Type: application/json" \
     *     -d '{"username": "alice", "password": "alice123"}'
     *
     * This endpoint acts as a proxy to Keycloak's token endpoint for convenience.
     * In a real app, the client would typically talk to Keycloak directly.
     */
    @PostMapping("/token")
    public Map<String, Object> getToken(@RequestBody Map<String, String> credentials) {
        String username = credentials.get("username");
        String password = credentials.get("password");
        return tokenClient.getTokenWithPassword(username, password);
    }

    /**
     * Get a token using Client Credentials Grant (machine-to-machine).
     *
     * USAGE:
     *   curl -X POST http://localhost:8080/api/public/client-token
     *
     * No user credentials needed — the app authenticates as itself.
     */
    @PostMapping("/client-token")
    public Map<String, Object> getClientToken() {
        return tokenClient.getTokenWithClientCredentials();
    }

    /**
     * Refresh an access token using a refresh token.
     *
     * USAGE:
     *   curl -X POST http://localhost:8080/api/public/refresh \
     *     -H "Content-Type: application/json" \
     *     -d '{"refresh_token": "<your-refresh-token>"}'
     */
    @PostMapping("/refresh")
    public Map<String, Object> refreshToken(@RequestBody Map<String, String> body) {
        String refreshToken = body.get("refresh_token");
        return tokenClient.refreshToken(refreshToken);
    }
}
