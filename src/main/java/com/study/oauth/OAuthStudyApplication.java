package com.study.oauth;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * OAuth2 & JWT Study Application
 *
 * This application demonstrates how OAuth2 and JWT work together using:
 * - Keycloak as the Authorization Server (issues tokens)
 * - Spring Boot as the Resource Server (validates tokens and protects endpoints)
 *
 * KEY CONCEPTS:
 * - OAuth2 is an AUTHORIZATION framework — it determines what you can access.
 * - JWT (JSON Web Token) is a TOKEN FORMAT — a compact, self-contained way to represent claims.
 * - OpenID Connect (OIDC) is an AUTHENTICATION layer on top of OAuth2 — it proves who you are.
 *
 * FLOW OVERVIEW:
 * 1. Client requests a token from Keycloak (Authorization Server)
 * 2. Keycloak authenticates the user/client and returns a signed JWT
 * 3. Client sends the JWT in the Authorization header: "Bearer <token>"
 * 4. Spring Security validates the JWT signature using Keycloak's public keys (JWKS)
 * 5. If valid, the request proceeds; if not, 401 Unauthorized is returned
 */
@SpringBootApplication
public class OAuthStudyApplication {

    public static void main(String[] args) {
        SpringApplication.run(OAuthStudyApplication.class, args);
    }
}
