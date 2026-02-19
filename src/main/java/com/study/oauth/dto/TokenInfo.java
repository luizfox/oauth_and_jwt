package com.study.oauth.dto;

import java.util.List;
import java.util.Map;

/**
 * DTO to display decoded JWT information.
 *
 * A JWT has three parts separated by dots: HEADER.PAYLOAD.SIGNATURE
 *
 * - HEADER: Metadata about the token (algorithm used, token type)
 *   Example: {"alg": "RS256", "typ": "JWT", "kid": "key-id-123"}
 *
 * - PAYLOAD: The claims — actual data about the user/client
 *   Example: {"sub": "user-uuid", "roles": ["admin"], "exp": 1700000000}
 *
 * - SIGNATURE: Cryptographic signature that proves the token wasn't tampered with.
 *   Created by: SIGN(base64(header) + "." + base64(payload), privateKey)
 *   Verified by: using the Authorization Server's public key (from JWKS endpoint)
 */
public record TokenInfo(
        // Header fields
        String algorithm,       // e.g., "RS256" — RSA with SHA-256
        String tokenType,       // e.g., "JWT"
        String keyId,           // Key ID used to sign this token (matches a key in JWKS)

        // Payload fields
        String subject,         // "sub" claim — unique user identifier
        String issuer,          // "iss" claim — who issued the token (Keycloak URL)
        List<String> audience,  // "aud" claim — intended recipients
        String issuedAt,        // "iat" claim — when the token was created
        String expiresAt,       // "exp" claim — when the token expires
        String preferredUsername,
        String email,
        List<String> roles,     // Custom claim with user's realm roles

        // Full maps for exploration
        Map<String, Object> allHeaders,
        Map<String, Object> allClaims,

        // Educational note
        String explanation
) {}
