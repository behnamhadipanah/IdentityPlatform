# ADR 0002: Implement the OAuth 2.0 / OIDC endpoints in-house on Microsoft.IdentityModel

- Status: Proposed
- Date: 2026-12-19

## Context

The Protocol Host must not own users, clients or sessions, must issue per-realm issuers under one host, and must
follow RFC 9700. Ready-made servers (OpenIddict, Duende IdentityServer) bring their own application/token stores and
single-issuer assumptions, and Duende needs a commercial licence.

## Decision

- Protocol endpoints are implemented in the Protocol module and read clients, users, roles, sessions and keys only
  through other modules' contracts.
- No hand-written cryptography: JWT creation/validation uses `Microsoft.IdentityModel.JsonWebTokens` (MIT),
  password hashing uses ASP.NET Core Identity's `PasswordHasher`, randomness uses `RandomNumberGenerator`.
- Scope of this MVP: authorization code + PKCE S256 (mandatory for all clients), refresh rotation with reuse
  detection, client credentials, discovery, JWKS, UserInfo, RP-initiated logout, revocation, introspection.
  Implicit and password grants are not implemented.
- Issuer format `{PublicBaseUrl}/tenants/{tenant}/realms/{realm}`, endpoint paths match Keycloak's
  `/protocol/openid-connect/*` so client libraries configured for Keycloak only need a new issuer URL.

## Consequences

- We own protocol correctness. Before claiming compliance, run the OpenID Foundation conformance suite
  (Basic OP, Config OP) and record a Protocol Conformance Report (backlog item).
- Not yet supported: PAR, DPoP, JAR, front/back-channel logout, consent screens, `offline_access` semantics.
