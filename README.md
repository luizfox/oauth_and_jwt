# OAuth2 & JWT Study Project

A hands-on Spring Boot project to learn OAuth2 and JWT concepts using **Keycloak** as the Authorization Server.

## Architecture

```
┌──────────┐         ┌──────────────────┐         ┌───────────────┐
│  Client   │──(1)──▶│    Keycloak       │         │  Spring Boot  │
│ (curl)    │◀──(2)──│ (Auth Server)     │         │ (Resource     │
│           │        │ localhost:8180    │         │  Server)      │
│           │──(3)──────────────────────────────▶│ localhost:8080 │
│           │◀──(4)──────────────────────────────│               │
└──────────┘         └──────────────────┘         └───────┬───────┘
                              ▲                           │
                              │ (5) Fetch public keys     │
                              │     (JWKS endpoint)       │
                              └───────────────────────────┘
```

1. Client requests token from Keycloak (with credentials)
2. Keycloak returns signed JWT (access_token + refresh_token)
3. Client calls API with `Authorization: Bearer <token>`
4. Spring Boot validates JWT and returns response
5. Spring Boot fetches Keycloak's public keys to verify JWT signatures

## Prerequisites

- Java 21
- Docker & Docker Compose

## Quick Start

### 1. Start Keycloak + PostgreSQL

```bash
cd oauth_and_jwt
docker compose up -d
```

Wait ~30 seconds for Keycloak to start. Verify at: http://localhost:8180 (admin/admin)

### 2. Start the Spring Boot App

```bash
./gradlew bootRun
```

### 3. Test the Endpoints

#### Public endpoint (no token needed)
```bash
curl http://localhost:8080/api/public
```

#### Get a token (Resource Owner Password Grant)
```bash
# As alice (user role)
TOKEN=$(curl -s -X POST http://localhost:8080/api/public/token \
  -H "Content-Type: application/json" \
  -d '{"username": "alice", "password": "alice123"}' | jq -r .access_token)

echo $TOKEN

# As bob (admin role)
ADMIN_TOKEN=$(curl -s -X POST http://localhost:8080/api/public/token \
  -H "Content-Type: application/json" \
  -d '{"username": "bob", "password": "bob123"}' | jq -r .access_token)
```

#### Call protected endpoint (any authenticated user)
```bash
curl http://localhost:8080/api/protected -H "Authorization: Bearer $TOKEN"
```

#### Inspect your JWT
```bash
curl -s http://localhost:8080/api/protected/token-info \
  -H "Authorization: Bearer $TOKEN" | jq .
```

#### Test role-based access
```bash
# Alice (user role) → 403 Forbidden
curl -w "\nHTTP Status: %{http_code}\n" \
  http://localhost:8080/api/admin -H "Authorization: Bearer $TOKEN"

# Bob (admin role) → 200 OK
curl -s http://localhost:8080/api/admin \
  -H "Authorization: Bearer $ADMIN_TOKEN" | jq .
```

#### Client Credentials Grant (machine-to-machine)
```bash
curl -s -X POST http://localhost:8080/api/public/client-token | jq .
```

#### Refresh a token
```bash
REFRESH_TOKEN=$(curl -s -X POST http://localhost:8080/api/public/token \
  -H "Content-Type: application/json" \
  -d '{"username": "alice", "password": "alice123"}' | jq -r .refresh_token)

curl -s -X POST http://localhost:8080/api/public/refresh \
  -H "Content-Type: application/json" \
  -d "{\"refresh_token\": \"$REFRESH_TOKEN\"}" | jq .
```

## Pre-configured Users

| User  | Password  | Roles        |
|-------|-----------|--------------|
| alice | alice123  | user         |
| bob   | bob123    | admin, user  |

## Pre-configured Clients

| Client            | Type         | Secret            | Use Case                    |
|-------------------|--------------|-------------------|-----------------------------|
| study-app         | Confidential | study-app-secret  | Client credentials, server  |
| study-app-public  | Public       | —                 | Password grant (learning)   |

## Key Concepts

### OAuth2 Grant Types
- **Password Grant**: User gives credentials → gets token (deprecated, for learning)
- **Client Credentials**: App authenticates as itself → gets token (machine-to-machine)
- **Authorization Code + PKCE**: User redirected to login page → gets token (production standard)

### JWT Structure
```
eyJhbGciOi...  .  eyJzdWIiOi...  .  SflKxwRJSM...
    HEADER           PAYLOAD          SIGNATURE
```

### HTTP Status Codes
- **200** — Success (valid token, sufficient permissions)
- **401** — No token or invalid/expired token
- **403** — Valid token but insufficient role

## Keycloak Admin Console

Access at http://localhost:8180 with admin/admin to explore:
- Realm Settings → study-realm
- Clients → study-app, study-app-public
- Users → alice, bob
- Realm Roles → user, admin

## Cleanup

```bash
docker compose down -v  # stops containers and removes volumes
```
