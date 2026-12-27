# Integrating an application (for example Flonixo)

1. Create a tenant and a realm for the product (management API).
2. Register clients in that realm:
   - Browser SPA: `type: public`, `redirectUris` (exact), `postLogoutRedirectUris`, `allowedOrigins`,
     `audiences: ["<api-audience>"]`.
   - Backend calling other APIs as itself: `type: confidential`, `allowedGrantTypes: ["client_credentials"]`.
   - To put an application's own user id (or any other user attribute) into tokens, list the attribute keys in the
     client's `userAttributeClaims`, for example `["flonixo_user_id"]`, and set the attribute on each user
     (`attributes` on the user). The value is copied into the access and ID tokens as a claim of the same name.
     Platform claims (`sub`, `roles`, `amr`, `azp`, ...) cannot be replaced this way.
   - To repeat the platform user id under the application's own claim name (Keycloak's "user property id"
     mapper), set the client's `userIdClaim`, for example `"flonixo_user_id"`. Send `""` to clear it.
3. Point the application's OIDC library at the realm issuer
   `https://<host>/tenants/<tenant>/realms/<realm>`; discovery provides every endpoint.
   Add `ui_locales=fa` (or `en`) to the authorization request to open the sign-in pages, and the emails they send, in
   the language of your application. Without it they follow the browser.
4. In the API, validate JWT access tokens:
   - `Authority` = realm issuer (keys come from the JWKS endpoint),
   - `Audience` = the value configured on the client,
   - accept only `RS256`, check `typ` = `at+jwt`,
   - access tokens also carry `azp` (the client that asked for the token), `auth_time` and `amr`
     (authentication methods, for example `["pwd"]`),
   - map roles from the `roles` claim (`RoleClaimType = "roles"`), user name from `preferred_username`.

ASP.NET Core example:

```csharp
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.Authority = "https://id.example.com/tenants/flonixo/realms/main";
        o.Audience = "flonixo-api";
        o.MapInboundClaims = false;
        o.TokenValidationParameters.NameClaimType = "preferred_username";
        o.TokenValidationParameters.RoleClaimType = "roles";
        o.TokenValidationParameters.ValidTypes = ["at+jwt"];
        o.TokenValidationParameters.ValidAlgorithms = ["RS256"];
    });
```

Users and roles are provisioned through `/api/v1/tenants/{tenantId}/realms/{realmId}/users` and `/roles`.
SCIM provisioning is on the roadmap.
