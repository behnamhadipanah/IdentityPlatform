# Identity Platform API

A multi-tenant Identity & Access Management platform in the spirit of Keycloak, built on .NET 10 and PostgreSQL.
Hierarchy: **Platform → Tenant → Realm**. Each realm is its own OpenID Connect issuer with its own users, clients,
roles, sessions and signing keys.

> Status: **MVP / not production-ready.** Covers the Notion plan's MVP slice (Tenant/Realm, Client Registry,
> Directory, Authentication & Session basics, Key Management basics, OAuth 2.0 / OIDC). SAML, SCIM, UMA and
> federation are not built yet; the Angular consoles live in [IdentityPlatform.ui](https://github.com/behnamhadipanah/IdentityPlatform.ui). No standards conformance is claimed until the OpenID
> conformance suite has been run. See [docs/gap-analysis.md](docs/gap-analysis.md).

New here? The [user guide](docs/user-guide.md) ([فارسی](docs/user-guide.fa.md)) shows how to create users, sign in, manage the
platform and connect a website.

## Quick start

```bash
docker compose up --build
# Admin: admin / change-me-admin-password (set IDP_ADMIN_PASSWORD to override)
open http://localhost:8080/tenants/platform/realms/master/.well-known/openid-configuration
```

Without Docker for the API (PostgreSQL still required):

```bash
docker compose up -d postgres
export Bootstrap__AdminUsername=admin Bootstrap__AdminPassword='a-long-dev-password' Bootstrap__AdminCliSecret='a-long-random-cli-secret'
dotnet run --project src/Host/IdentityPlatform.Api
```

Get a management token with the bootstrap `admin-cli` client and create a tenant:

```bash
TOKEN=$(curl -s -u admin-cli:$Bootstrap__AdminCliSecret -d grant_type=client_credentials \
  http://localhost:8080/tenants/platform/realms/master/protocol/openid-connect/token | jq -r .access_token)
curl -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"slug":"acme","displayName":"Acme"}' http://localhost:8080/api/v1/platform/tenants
```

OpenAPI document: `GET /openapi/v1.json`. Health: `/health/live`, `/health/ready`.

## Endpoints

### OpenID Connect (per realm)

Issuer: `{PublicBaseUrl}/tenants/{tenantSlug}/realms/{realmSlug}`. Paths under the issuer follow Keycloak's layout so
existing OIDC client libraries work unchanged:

| Endpoint | Path |
| --- | --- |
| Discovery | `/.well-known/openid-configuration` |
| Authorization (hosted login) | `/protocol/openid-connect/auth` |
| Token | `/protocol/openid-connect/token` |
| UserInfo | `/protocol/openid-connect/userinfo` |
| JWKS | `/protocol/openid-connect/certs` |
| End session | `/protocol/openid-connect/logout` |
| Revocation (RFC 7009) | `/protocol/openid-connect/revoke` |
| Introspection (RFC 7662) | `/protocol/openid-connect/token/introspect` |
| Identity provider sign-in | `/broker/{alias}/login` (same query as `/auth`), callback `/broker/{alias}/endpoint` (GET for OpenID Connect, POST = SAML ACS) |
| SAML service provider metadata (per SAML provider) | `/broker/{alias}/endpoint/descriptor` |
| SAML 2.0 IdP metadata | `/protocol/saml/descriptor` |
| SAML 2.0 SSO and SLO (Redirect and POST bindings) | `/protocol/saml` |
| Self-registration (realm `registrationAllowed`) | `/protocol/openid-connect/registrations` (same query as `/auth`) |
| Email verification link | `/protocol/openid-connect/verify-email?token=...` |
| Forgot password (realm `resetPasswordAllowed`) | `/protocol/openid-connect/forgot-password` (same query as `/auth`) |
| Password reset link | `/protocol/openid-connect/reset-password?token=...` |

Supported: authorization code + PKCE (S256, mandatory for every client), refresh tokens with rotation and reuse
detection, client credentials (confidential clients only), `client_secret_basic` / `client_secret_post` / `none`,
`prompt=none|login`, `max_age`, RFC 9207 `iss` in authorization responses, RFC 9068 `at+jwt` access tokens (RS256).
Not supported by design: implicit and resource owner password grants.

**Self-registration.** With the realm setting `registrationAllowed`, the hosted login shows "Create an account". The
registration page runs inside the authorization request, so a new user continues to the client like after a sign-in.
With `verifyEmail`, the user gets a single-use link (12 hours) and cannot sign in until they open it; signing in
earlier sends a fresh link. The link never signs the user in by itself. Mail is sent through `Email:Smtp:*`
(`Host`, `Port`, `EnableSsl`, `Username`, `Password`, `From`); without a host it is only logged (with the link in
Development only).

**Password reset.** With `resetPasswordAllowed`, the hosted login shows "Forgot password?". The answer is the same
whether or not an account matches. A matching enabled user with an email gets a single-use link (30 minutes). Setting
the new password applies the realm policy, clears a lockout, marks the email verified and revokes every session of
the user.

**Two-step verification (TOTP) and step-up.** A second factor is asked for when the user already has an
authenticator, the realm sets `requireMfa` or lists one of the user's roles in `mfaRequiredRoles`, or the client sends
`acr_values=2`. A user who needs one and has none scans a QR code (RFC 6238: SHA-1, 6 digits, 30 s) during that
sign-in. Codes are accepted once, within one step of drift, and wrong codes count toward the realm lockout. Success
adds `otp` to `amr`; tokens carry `acr` `"1"` (password) or `"2"` (second factor) and a fresh `auth_time`, so a
client steps up with `acr_values=2` (plus `max_age` for freshness). With `prompt=none` a missing second factor
returns `interaction_required`. Admins reset an authenticator with
`DELETE /api/v1/tenants/{t}/realms/{r}/users/{id}/credentials/otp`.

**Passkeys (WebAuthn).** With `passkeysEnabled`, the hosted login offers "Sign in with a passkey" (a discoverable
passkey with user verification, no password), a passkey as the second step for users who registered one, and a
passkey instead of an authenticator app when two-step verification is set up. Passkey sign-ins add `hwk` to `amr`, so
tokens carry `acr` `"2"`. The relying party id is the host of `PublicBaseUrl` and the only accepted origin is its
origin, so serve the platform over HTTPS on its own host in production. Browsers refuse passkeys on an IP address, so
they are not offered when `PublicBaseUrl` is one (use `http://localhost:…` rather than `http://127.0.0.1:…` locally). Attestation is not requested. The pages load
one same-origin script (`…/protocol/openid-connect/passkeys.js`, CSP `script-src 'self'`). Admins list and remove
passkeys under `…/users/{id}/credentials/passkeys`.

**Webhooks (user events).** A realm can post user events to applications, like Keycloak event listeners. Create one
with `POST …/realms/{realmId}/webhooks` and `{ "url", "eventTypes", "signatureHeader"?, "secret"? }`. Event types:
`SEND_RESET_PASSWORD`, `RESET_PASSWORD` (reset link used) and `UPDATE_PASSWORD` (set by an admin). The body is JSON
`{ issuerEventId, eventType, userId, externalSubject, occurredAt, tenantId, realmId }` with no secrets; the signature
header (default `X-IdentityPlatform-Signature`) carries the lowercase hex HMAC-SHA256 of the exact body, keyed with the
base64 `secret` you give (32+ bytes) or one generated and returned once. Events are queued in an outbox and sent in
the background; a 2xx or 409 completes a delivery, anything else is retried with backoff (10 s doubling to 1 h, 12
attempts). URLs must be https (http only for loopback or with `Webhooks:AllowHttp=true`), and redirects are not
followed.

### Login app (JSON mode)

The built-in sign-in, two-step, registration and password pages can be replaced by the Angular login app from
[IdentityPlatform.ui](https://github.com/behnamhadipanah/IdentityPlatform.ui) (project `login`). It has to run on the
issuer's origin, because the SSO and antiforgery cookies and passkeys (WebAuthn relying party) only work there:

```bash
export LoginUi__Path=/login                                        # where the app lives on this origin
export LoginUi__RootPath=../IdentityPlatform.ui/dist/login/browser  # ng build login (base href /login/)
```

With `LoginUi:Path` set, a browser that would get a hosted login page from `/auth`, `/registrations`,
`/forgot-password` or `/reset-password` is redirected to `{Path}/[register|forgot-password|reset-password]?tenant=…&realm=…`
plus the original query. With `LoginUi:RootPath` set as well, the API serves the app there with its own CSP
(`script-src 'self'; connect-src 'self'`; `form-action` also allows https and loopback http, so the app can post a
SAML response to the client's ACS URL). A reverse proxy can serve it instead (leave `RootPath` empty).

The app drives the same endpoints with the header `X-IdentityPlatform-Login: json`. Each response is the next step as
JSON: `login`, `otp`, `otp-setup` (secret, `otpauth://` URI, QR data URL), `register`, `forgot-password`,
`reset-password`, `message`, `redirect` (`location` to follow) or `saml-post` (post `fields` as a form to `action`;
the answer to a SAML client). Every step carries a fresh antiforgery token
(`antiforgery.field`/`token`) for the next form post, and validation, lockout, tickets and sessions are the same code
path as the HTML pages. Passkey steps include the WebAuthn options and a `state`; the app posts `passkey_state` and
`passkey_response` like the built-in `passkeys.js`. The custom header needs a CORS preflight, which only allows
`Authorization` and `Content-Type`, so other origins cannot use JSON mode.

### Languages

Sign-in pages, the login app's JSON steps, problem details (`title`) and account emails are in English or Persian.
The platform uses the first of these that names a language it has: `ui_locales` (OpenID Connect; also listed in
discovery), then `Accept-Language`, then English. `code` in problem details, OAuth `error_description`, SCIM errors,
logs and audit entries do not change with the language.

In code, write the English text. `Error` messages and `MessageView` are translated where they leave the API; other text
people see goes through `UiText.T` or `UiText.Format`. Add its Persian translation to `PersianText`; `UiTextTests`
fails when one is missing.

### Account API (per realm)

Self-service for the signed-in user, like Keycloak's account REST API, at `{issuer}/account`. Call it with an access
token from that realm whose audience includes `account` (give the realm's `account-console` client the audience
`account`) and whose scope includes `openid`. The token's session must still be active. CORS follows the realm's
client origins.

| Route | What it does |
| --- | --- |
| `GET /account`, `PUT /account` | Read the profile; change `firstName`, `lastName`, `email` (a new email is unverified) |
| `POST /account/password` | `{ currentPassword, newPassword }`. The current password counts toward the lockout; other sessions are signed out; sends `UPDATE_PASSWORD` to webhooks |
| `GET /account/sessions`, `DELETE /account/sessions`, `DELETE /account/sessions/{id}` | Own active sessions (`current` marks this one); sign out all others or one |
| `GET /account/credentials` | Authenticator configured or not, passkeys, whether passkeys are enabled |
| `POST /account/credentials/otp/setup`, `POST /account/credentials/otp` | New authenticator: secret, `otpauth://` URI, QR code (data URL) and a 10-minute setup token bound to the user; then `{ setupToken, code }` |
| `DELETE /account/credentials/otp`, `DELETE /account/credentials/passkeys/{id}` | Remove the authenticator or a passkey |
| `GET /account/linked-accounts`, `DELETE /account/linked-accounts/{alias}` | Identity providers and the user's links to them; a link that is the only way to sign in cannot be removed |

Authenticator and passkey changes need a sign-in from the last 5 minutes. Otherwise the answer is 401 with
`WWW-Authenticate: Bearer error="insufficient_user_authentication", max_age=300` (RFC 9470), and the client signs the
user in again with `max_age`. Passkeys are registered during sign-in (WebAuthn only accepts the platform's own
origin), not from the account API.

The bootstrap creates `account-console` in the platform realm when `Bootstrap:AccountConsoleRedirectUris` is set
(with `AccountConsolePostLogoutRedirectUris` and `AccountConsoleOrigins`), next to `admin-console`
(`Bootstrap:AdminConsole*`).

### Management API (`/api/v1`)

Requires an access token from the platform realm (`platform/master`) whose audience is `identityplatform-admin-api`.
Platform admins carry the `platform-admin` role and can call everything. Tenant admins are platform-realm users with
the role `tenant-admin:{tenantId}`: they can read their tenant and manage its realms and everything inside them, but
not other tenants, the platform realm or platform-wide routes. `GET /api/v1/me` tells a console which of these the
caller is.

| Resource | Routes |
| --- | --- |
| Tenants | `/api/v1/platform/tenants` (CRUD, `suspend`, `activate`, `disable`) |
| Tenant admins | `/api/v1/platform/tenants/{tenantId}/admins` (list, `PUT`/`DELETE` `{userId}`; platform admins only) |
| Me | `/api/v1/me` (`platformAdmin`, administered `tenants`) |
| Realms | `/api/v1/tenants/{tenantId}/realms` (CRUD with token/session/password/lockout settings, `suspend`, `activate`) |
| Clients | `…/realms/{realmId}/clients` (CRUD, `rotate-secret`, `enable`, `disable`; `protocol` `openid-connect` or `saml`) |
| Users | `…/realms/{realmId}/users` (CRUD/search, `DELETE` also ends sessions and removes role assignments and links, `enable`, `disable`, `password`, `unlock`, `credentials/otp`, `credentials/passkeys`) |
| Groups | `…/realms/{realmId}/groups` (CRUD, `members/{userId}`) |
| Roles | `…/realms/{realmId}/roles` (CRUD, `?clientId=` for client roles; assign to `users/{userId}`, `groups/{groupId}` or `clients/{clientId}`; `members`; `composites/{childRoleId}`) |
| Role mappings | `…/users/{userId}/role-mappings` (direct, from groups, effective), `…/users/{userId}/roles` (effective realm roles) |
| Sessions | `…/users/{userId}/sessions`, `…/sessions/{sessionId}` |
| Signing keys | `…/realms/{realmId}/keys` (list, `rotate`, `{kid}/retire`) |
| Audit | `/api/v1/platform/audit-events` (`verify` checks the hash chain), `…/realms/{realmId}/audit-events` |
| Authorization | `…/realms/{realmId}/clients/{clientId}/authz/` `resources`, `policies`, `permissions` (CRUD) and `evaluate` |
| Identity providers | `…/realms/{realmId}/identity-providers` (CRUD by `alias`, `discover`, `import-saml-metadata`), `…/users/{userId}/federated-identities` (list, `DELETE {alias}`) |
| Webhooks | `…/realms/{realmId}/webhooks` (create, list, `enable`, `disable`, delete, `{id}/deliveries`) |

### Roles

A role is a realm role, or a client role when it is created with a `clientId`. Roles can be assigned to users,
confidential clients (for `client_credentials`) and groups, whose members inherit them. A composite role grants the
roles it includes; adding an include that would make the hierarchy cyclic is refused with `role.composite.cycle`.
Access tokens carry the effective realm roles in `roles` and client roles Keycloak-style in
`resource_access: { "<clientId>": { "roles": [...] } }`. Realm role requirements such as `mfaRequiredRoles` use the
effective roles too.

Every tenant-scoped route first checks that the realm belongs to the tenant in the URL; otherwise it answers 404.

### Authorization services and UMA 2.0

Any confidential client can act as a resource server. Its resources have scopes, an optional type, URIs, attributes and
optionally a user as owner. Policies decide who gets access:

| Type | Grants when |
| --- | --- |
| `role` | the subject holds the roles (`name` for realm roles, `clientId/name` for client roles; `requireAllRoles` optional) |
| `user`, `group`, `client` | the user, one of the user's groups, or the requesting client is listed |
| `time` | the time is within `notBefore`/`notOnOrAfter` and, optionally, the UTC hours `hourFrom`-`hourTo` |
| `attribute` | every condition holds on `subject`, `resource` or `context` attributes (`equals`, `not_equals`, `in`, `not_in`, `exists`, `not_exists`) |
| `aggregate` | its policies agree under `unanimous`, `affirmative` or `consensus` (at most 3 levels, no cycles) |

Any policy can use `logic: "negative"`. A permission links resources (by id or `resourceType`) and/or scopes to
policies and has its own decision strategy. Evaluation is deny-by-default: a scope with no permission is denied, and
every permission that applies must grant. Owners always have access to their resources. Each decision carries a reason
(`owner`, `shared`, `granted`, `no_permission`, `denied_by_permission`, `unknown_scope`) and per-policy results.
`POST …/authz/evaluate` runs the same engine for a user or client (what-if).

UMA 2.0 endpoints live under the realm issuer (`/.well-known/uma2-configuration` lists them):

- **Protection API.** Call it with the resource server's own `client_credentials` token (PAT). `authz/protection/resource_set` registers resources in Keycloak's format: `name`, `resource_scopes`, `owner`, `ownerManagedAccess`. `authz/protection/permission` answers `{ "ticket": … }`; a ticket is single-use and valid for 5 minutes.
- **Token endpoint.** Use `grant_type=urn:ietf:params:oauth:grant-type:uma-ticket` with the requesting party's access token as Bearer. Send `ticket`, or `audience` plus `permission=resource#scope1,scope2`. A confidential client can also ask for itself with its secret. The client must list the grant in `allowedGrantTypes`.
  - The RPT's `aud` is the resource server, and `authorization.permissions` lists `rsid`, `rsname` and `scopes`.
  - `response_mode=decision` and `response_mode=permissions` answer without a token.
  - Refusals are `request_denied`. With `submit_request=true` on an owner-managed resource, the owner is asked and the refusal is `request_submitted`.
- **Introspection.** Introspecting an RPT returns its `permissions`.
- **Account API.** Owners use `/account/resources`, `…/{id}/permissions` (`PUT { username, scopes }`), `…/pending-requests/{id}/approve|deny` and `DELETE …/shares/{id}`. Other users see what was shared with them at `/account/resources/shared-with-me`.

### Identity brokering (OpenID Connect)

A realm can let users sign in with an external OpenID Connect provider (Keycloak's identity providers). Create one under
`…/identity-providers` with an `alias`, a `displayName` and `oidc` settings: `issuer`, `authorizationUrl`, `tokenUrl`,
`jwksUrl`, optional `userInfoUrl`, `clientId`, `clientSecret` (stored encrypted, never returned), `clientAuthMethod`
(`client_secret_basic` or `client_secret_post`), `scopes` (must include `openid`) and `usernameClaim`.
`POST …/identity-providers/discover { issuer }` reads the provider's discovery document and returns the endpoints.
Register the provider's `redirectUri` (`{issuer}/broker/{alias}/endpoint`) as the callback at the external provider.

- The sign-in page lists enabled providers (unless `hideOnLogin`); `kc_idp_hint={alias}` on `/auth` skips the page.
- The broker uses the code flow with PKCE (S256), `state` and `nonce` kept in an encrypted, path-scoped cookie, and
  validates the ID token against the provider's JWKS (issuer, audience, `azp`, expiry, nonce; RS/PS/ES algorithms only).
  A userinfo response must carry the same `sub`.
- First sign-in: a new user (no password) is created and linked. If a local user already has the same email, the
  accounts are linked automatically only when the provider has `trustEmail`, the provider says the email is verified and
  the local email is verified; otherwise the user signs in to the local account once (password, passkey or another
  linked provider) and the link is made then.
- `syncMode`: `import` copies the profile once, `force` updates email and names at every sign-in.
- Sessions started this way have `amr` `fed`; the realm's second-factor rules still apply.
- Provider URLs must use https (http only for loopback, or with `Federation:AllowHttp=true`).

### Identity brokering (SAML 2.0)

A provider with `"type": "saml"` signs users in through an external SAML IdP; the realm is the service provider.
`saml` settings: `entityId` (the IdP's), `singleSignOnUrl` (HTTP-Redirect binding), `signingCertificates` (one or more,
PEM or base64 DER), optional `metadataUrl`, `nameIdFormat` (`unspecified`, `email`, `persistent`, `transient`),
`wantAssertionsSigned` (default true), and attribute names: `principalAttribute` (empty = NameID), `usernameAttribute`
(empty = NameID), `emailAttribute`, `firstNameAttribute`, `lastNameAttribute`.
`POST …/identity-providers/import-saml-metadata { metadataUrl }` (or `{ metadataXml }`) reads the IdP's metadata and
returns those values. Give the IdP the realm's SP metadata from `{issuer}/broker/{alias}/endpoint/descriptor`:
entity ID = issuer, ACS = `{issuer}/broker/{alias}/endpoint` (HTTP-POST).

- AuthnRequests are signed with the realm key (Redirect binding, RSA-SHA256); RelayState carries the broker state.
- The Response must come back to this ACS URL for this request (`Destination`, `InResponseTo`), from the IdP's
  entity ID, with status Success and exactly one plain assertion (encrypted assertions are not supported). The
  assertion must be signed by one of the provider's certificates (or the response, with `wantAssertionsSigned`
  false), have a bearer confirmation for this ACS that has not expired, a valid `Conditions` window and an audience
  restriction for the realm's entity ID. Assertion IDs are remembered until they expire (replay).
- Certificate rollover: any of the stored certificates may sign. With `metadataUrl` set, a response that no stored
  certificate verifies makes the broker read the metadata again (at most once a minute) and retry with its certificates.
- The IdP's POST to the ACS URL is cross-site, so the SameSite=Lax broker cookie is not sent with it: the endpoint
  answers with a page that posts the same fields again from the realm's origin, and checks them then.
- Emails from a SAML provider count as verified only with `trustEmail`.

### SAML 2.0 identity provider

A realm is also a SAML IdP: entity ID = issuer, metadata at `{issuer}/protocol/saml/descriptor`, and one endpoint
`{issuer}/protocol/saml` for AuthnRequest and LogoutRequest (HTTP-Redirect or HTTP-POST binding). Register the
service provider as a client with `"protocol": "saml"`: `clientId` is the SP entity ID, `redirectUris` are its assertion
consumer service (ACS) URLs, and `saml` holds `nameIdFormat` (`username`, `email`, `persistent` = user id, `transient`),
`signResponse`, `signAssertions`, `requireSignedRequests`, `signingCertificate` (the SP's certificate, PEM or base64
DER) and `singleLogoutUrl`. SAML clients are public and have no OAuth grants or scopes.

- Requests are checked for version, a fresh `IssueInstant` (5 minutes, 1 minute clock skew), `Destination`, an
  enabled SAML client as `Issuer`, an exactly registered ACS URL, and replay (request IDs are remembered per client).
  A signature is always verified when the client has a certificate (RSA-SHA256/384/512; SHA-1 is refused), and is
  required with `requireSignedRequests`. XML with a DTD is refused; enveloped signatures must reference the root
  element and the signed ID must be unique (signature wrapping).
- The sign-in runs on the normal pages (password, second factor, passkeys, identity providers, the login app), so the
  realm's rules apply. `ForceAuthn` means `prompt=login` and `IsPassive` means `prompt=none`.
- The answer is posted to the ACS URL: a Response with one bearer assertion (`Recipient`, `InResponseTo`,
  `AudienceRestriction` = SP entity ID, 5-minute `NotOnOrAfter`, `SessionIndex` = SSO session id) signed with the
  realm key (exclusive C14N, RSA-SHA256, the certificate in `KeyInfo`). Attributes: `username`, `email`, `firstName`,
  `lastName`, `roles` (realm roles plus the client's own roles), `groups` and the client's `userAttributeClaims`.
  A passive request without a session gets status `NoPassive`.
- Each realm key has a self-signed certificate; metadata lists every published key, so SPs that read metadata follow a
  key rotation. Assertions are signed, not encrypted.
- LogoutRequest ends the browser's SSO session (and the session named by `SessionIndex` when the request is signed),
  then posts a signed LogoutResponse to `singleLogoutUrl`. Set `requireSignedRequests` so other sites cannot sign
  your users out.

### SCIM 2.0 provisioning

Each realm is a SCIM 2.0 service provider (RFC 7643/7644) at `{issuer}/scim/v2`, so a directory such as Microsoft
Entra ID or Okta can create, update and remove the realm's users and groups.

| Path | Methods |
| --- | --- |
| `/ServiceProviderConfig`, `/ResourceTypes[/{name}]`, `/Schemas[/{id}]` | `GET` (discovery) |
| `/Users`, `/Groups` | `GET` (list: `filter`, `startIndex`, `count`, `attributes`, `excludedAttributes`), `POST` |
| `/Users/.search`, `/Groups/.search` | `POST` (search request body) |
| `/Users/{id}`, `/Groups/{id}` | `GET`, `PUT`, `PATCH`, `DELETE` |

- Authentication: a confidential, enabled client of the realm gets a token with `grant_type=client_credentials` and
  `scope=scim`; add `scim` to the client's `allowedScopes` to allow it. User tokens, public clients, tokens without the
  scope and tokens of other realms are refused (401/403 with a SCIM error and `WWW-Authenticate`). The audit log
  records the changes with the client as the actor. Rate limit: `RateLimiting:ScimPermitsPerMinute` per IP (1200).
- Users: `userName` (the username, lower case), `name.givenName`/`familyName`, `emails` (one is kept: the primary, or
  the first; it counts as verified because the realm admin trusts the provisioning client), `active` (enabled),
  `password` (write-only, realm password policy), `externalId`, and `displayName`, `title` and the enterprise
  extension's `employeeNumber`, `costCenter`, `organization`, `division`, `department`, kept as user attributes of the
  same name. `groups` is read-only. `DELETE` deletes the user (sessions end, tokens and role assignments go).
- Groups: `displayName` (the group name), `externalId`, `members` (users only, up to 10,000).
- Filters: `eq ne co sw ew gt ge lt le pr`, `and`/`or`/`not`, parentheses and `emails[...]`/`members[...]`, on `id`,
  `userName`, `externalId`, `emails`, `name.givenName`, `name.familyName`, `active`, `meta.created`,
  `meta.lastModified` (users) and `id`, `displayName`, `externalId`, `members`, `meta.*` (groups). Other attributes
  answer `invalidFilter`. Pages hold at most 200 resources.
- PATCH follows RFC 7644 section 3.5.2 (paths with value filters and sub-attributes) and also accepts what Entra
  sends: capitalised op names, `"True"`/`"False"` strings, attribute paths as keys of a path-less value, and a `value`
  list on `remove`. Bulk, sorting and ETags are not offered (see `/ServiceProviderConfig`).

## Architecture

Modular monolith that keeps microservice boundaries ([ADR 0001](docs/adr/0001-modular-monolith.md)):

```
src/
  BuildingBlocks/     SharedKernel (Result, Entity, RealmScope, paging) and web/EF helpers
  Modules/<Name>/
    IdentityPlatform.<Name>.Contracts   the only thing other modules may reference
    IdentityPlatform.<Name>/            Domain / Application / Infrastructure / Api folders
  Host/IdentityPlatform.Api             composition root
tests/
  IdentityPlatform.UnitTests            domain rules, PKCE vectors, architecture rules
  IdentityPlatform.IntegrationTests     full HTTP flows against real PostgreSQL (Testcontainers)
```

| Module | Owns (schema) |
| --- | --- |
| Tenancy | tenants, realms (`tenancy`) |
| Clients | client registrations (`clients`) |
| Directory | users, password credentials, groups, memberships (`directory`) |
| AccessControl | realm and client roles, composites and assignments (`access_control`) |
| Sessions | SSO sessions (`sessions`) |
| Keys | per-realm signing keys, private part encrypted (`keys`) |
| Protocol | authorization codes, refresh tokens, SAML request replay cache (`protocol`) |
| Audit | audit events (`audit`) |
| Events | realm webhooks and their delivery outbox (`events`) |
| Federation | identity providers and links to external accounts (`federation`) |

Each module has its own DbContext, migrations and migration history table. `ConnectionStrings:<Module>` moves a
module to its own database; otherwise all modules share `ConnectionStrings:IdentityPlatform`.

## Security notes

- Passwords: ASP.NET Core Identity hasher (PBKDF2-HMAC-SHA512, salted, versioned); per-realm lockout; same error
  for unknown user, wrong password, locked and disabled accounts.
- Client secrets: 256-bit random, stored as SHA-256, shown once on create/rotate.
- Authorization codes and refresh tokens: stored as SHA-256, single use, consumed atomically.
- Signing keys: RSA-2048 per realm, private key encrypted with ASP.NET Core Data Protection
  ([ADR 0003](docs/adr/0003-signing-key-storage.md)). Persist the Data Protection key ring (`DataProtection:KeysPath`)
  and encrypt it with a certificate (`DataProtection:CertificatePath`); Production doesn't start without both.
- Hosted login: antiforgery token, `frame-ancestors 'none'`, no third-party assets, exact redirect URI matching.
- Rate limiting on login and token endpoints (`RateLimiting:ProtocolPermitsPerMinute`, per client IP).
- Secrets, passwords and tokens are never written to logs or audit details.
- Outbound requests to admin-configured URLs (webhooks, identity-provider discovery, tokens, JWKS and SAML metadata)
  connect only to public addresses: loopback, private, link-local and similar ranges are refused at connect time
  (SSRF). `OutboundHttp:AllowPrivateNetworks=true` lifts this (on in Development). See the
  [security assessment](docs/security/assessment-2026-12.md).
- HTTPS responses carry HSTS; the `Server` header is not sent.
- Audit log: append-only and tamper-evident. A database trigger refuses `UPDATE`, `DELETE` and `TRUNCATE` on
  `audit.audit_events` for every role. Each event also carries a gap-free `sequence` and an HMAC-SHA256 over the
  previous event's hash and its own content, keyed by `Audit:IntegrityKey` (base64, at least 32 bytes; keep it out of
  the database, e.g. in a secret store). `GET /api/v1/platform/audit-events/verify` walks the chain and returns
  `valid`, `firstInvalidSequence` and `reason` for a changed, removed or inserted event, plus `lastSequence` and
  `lastHash`: record those outside the database from time to time, so that a cut tail is noticed too. Without a key
  the chain falls back to SHA-256 (`keyed: false`), which shows accidental damage but not a deliberate rewrite.
  Events written before this chain existed are numbered but unhashed (`unchained`). Writers take a PostgreSQL
  advisory lock to extend the chain, so audit inserts are serialized across instances.
- Email verification tokens: 256-bit random, stored as SHA-256, single use, 12-hour lifetime, bound to the address
  they were sent to; links are built from `PublicBaseUrl`, never from the request Host header.

## Production

`docker-compose.yml` is for development only. Before production you need at least: TLS termination and a correct
`IdentityPlatform:PublicBaseUrl`, `ForwardedHeaders:KnownProxies`, a KMS/HSM-backed Data Protection key ring,
secret management for bootstrap credentials and `Audit:IntegrityKey`, PostgreSQL backups and restore tests
([backup, restore and DR](docs/operations/backup-and-restore.md)), capacity planning from the
[load, stress and soak results](docs/operations/performance.md), and the release gates in the
Notion "Testing Strategy & Definition of Done" page.

To build the Docker images and run them on a server, follow [the deployment guide](docs/operations/deployment.md).

Operations: [release checklist, rollback and runbooks](docs/operations/runbooks.md); monitoring config and alert
rules in `ops/monitoring`.

## Development

```bash
dotnet build IdentityPlatform.slnx
dotnet test tests/IdentityPlatform.UnitTests
dotnet test tests/IdentityPlatform.IntegrationTests   # needs Docker, or IDP_TEST_CONNECTION=<postgres connection string>
```

Add a migration for a module:

```bash
dotnet ef migrations add <Name> --project src/Modules/Directory/IdentityPlatform.Directory \
  --startup-project src/Modules/Directory/IdentityPlatform.Directory --output-dir Infrastructure/Migrations
```
