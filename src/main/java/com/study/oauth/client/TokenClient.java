package com.study.oauth.client;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.util.Map;

/**
 * Demonstrates programmatic OAuth2 token flows against Keycloak.
 *
 * This component shows how to obtain tokens using different OAuth2 grant types.
 * In a real application, you'd typically use Spring Security's OAuth2 client support,
 * but doing it manually here makes the HTTP interactions transparent for learning.
 *
 * GRANT TYPES DEMONSTRATED:
 *
 * 1. RESOURCE OWNER PASSWORD GRANT (grant_type=password)
 *    - User provides username + password directly to the app
 *    - App exchanges them for a token with the Authorization Server
 *    - DEPRECATED in OAuth 2.1 — only use for learning/legacy systems!
 *    - Problem: the app sees the user's password (bad for third-party apps)
 *
 * 2. CLIENT CREDENTIALS GRANT (grant_type=client_credentials)
 *    - No user involved — machine-to-machine authentication
 *    - Client authenticates with its own client_id + client_secret
 *    - Used for: microservice communication, background jobs, system integrations
 *
 * 3. TOKEN REFRESH (grant_type=refresh_token)
 *    - Uses a refresh token to get a new access token without re-authentication
 *    - Access tokens are short-lived (minutes); refresh tokens are longer-lived (hours/days)
 *    - The refresh token is exchanged for a fresh access token when the old one expires
 */
@Component
public class TokenClient {

    private final RestClient restClient;
    private final String tokenEndpoint;
    private final String confidentialClientId;
    private final String confidentialClientSecret;
    private final String publicClientId;

    public TokenClient(
            @Value("${keycloak.auth-server-url}") String authServerUrl,
            @Value("${keycloak.realm}") String realm,
            @Value("${keycloak.confidential-client-id}") String confidentialClientId,
            @Value("${keycloak.confidential-client-secret}") String confidentialClientSecret,
            @Value("${keycloak.public-client-id}") String publicClientId) {

        this.restClient = RestClient.create();

        // The token endpoint is a standard OIDC endpoint where clients request tokens.
        // Format: {auth-server}/realms/{realm}/protocol/openid-connect/token
        this.tokenEndpoint = authServerUrl + "/realms/" + realm + "/protocol/openid-connect/token";

        this.confidentialClientId = confidentialClientId;
        this.confidentialClientSecret = confidentialClientSecret;
        this.publicClientId = publicClientId;
    }

    /**
     * Resource Owner Password Grant — exchanges username/password for tokens.
     *
     * HTTP Request:
     * POST /realms/study-realm/protocol/openid-connect/token
     * Content-Type: application/x-www-form-urlencoded
     *
     * grant_type=password
     * &client_id=study-app-public
     * &username=alice
     * &password=alice123
     *
     * Response includes: access_token, refresh_token, expires_in, token_type
     */
    @SuppressWarnings("unchecked")
    public Map<String, Object> getTokenWithPassword(String username, String password) {
        String formBody = "grant_type=password"
                + "&client_id=" + publicClientId
                + "&username=" + username
                + "&password=" + password;

        return restClient.post()
                .uri(tokenEndpoint)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(formBody)
                .retrieve()
                .body(Map.class);
    }

    /**
     * Client Credentials Grant — machine-to-machine authentication.
     *
     * HTTP Request:
     * POST /realms/study-realm/protocol/openid-connect/token
     * Content-Type: application/x-www-form-urlencoded
     *
     * grant_type=client_credentials
     * &client_id=study-app
     * &client_secret=study-app-secret
     *
     * NOTE: No username/password — the CLIENT itself is authenticating.
     * The resulting token represents the client, not a user.
     */
    @SuppressWarnings("unchecked")
    public Map<String, Object> getTokenWithClientCredentials() {
        String formBody = "grant_type=client_credentials"
                + "&client_id=" + confidentialClientId
                + "&client_secret=" + confidentialClientSecret;

        return restClient.post()
                .uri(tokenEndpoint)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(formBody)
                .retrieve()
                .body(Map.class);
    }

    /**
     * Token Refresh — exchange a refresh token for a new access token.
     *
     * HTTP Request:
     * POST /realms/study-realm/protocol/openid-connect/token
     * Content-Type: application/x-www-form-urlencoded
     *
     * grant_type=refresh_token
     * &client_id=study-app-public
     * &refresh_token=<the-refresh-token>
     *
     * WHY REFRESH TOKENS?
     * - Access tokens have short lifetimes (e.g., 5 minutes) for security
     * - If stolen, an access token is only valid briefly
     * - Refresh tokens let you get new access tokens without re-entering credentials
     * - Refresh tokens are typically longer-lived but can be revoked server-side
     */
    @SuppressWarnings("unchecked")
    public Map<String, Object> refreshToken(String refreshToken) {
        String formBody = "grant_type=refresh_token"
                + "&client_id=" + publicClientId
                + "&refresh_token=" + refreshToken;

        return restClient.post()
                .uri(tokenEndpoint)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(formBody)
                .retrieve()
                .body(Map.class);
    }
}
