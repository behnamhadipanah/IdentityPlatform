# Security assessment, December 2026 (IP-059)

- **Scope:** the IdentityPlatform API at Main after PR #19, and IdentityPlatform.ui at Main after PR #8 (nginx front
  ends).
- **Method:**
  - dependency audit;
  - review of the attack surface and the high-risk code paths (protocol, federation, SAML, SCIM, webhooks, admin
    authorization);
  - black-box checks of a Release build running with `ASPNETCORE_ENVIRONMENT=Production` (headers, cookies, error
    bodies);
  - automated guards added to the test suites so the fixes stay fixed.
- **Not covered:** this is an internal assessment, not a third-party penetration test. That test, plus a DAST run
  (for example OWASP ZAP) against staging, remain release gates (see the end of this page).

## Result

No critical findings. One high and two medium findings were fixed in this change. The two low findings that were
left open as deployment requirements were addressed on 2026-12-26; only the KMS/HSM for L-2 remains.

| ID | Severity | Finding | Status |
| --- | --- | --- | --- |
| H-1 | High | SSRF through admin-configured outbound URLs | Fixed |
| M-1 | Medium | No HSTS | Fixed |
| M-2 | Medium | UI proxies dropped the original `X-Forwarded-Proto` | Fixed (UI) |
| L-1 | Low | Server software disclosed in headers | Fixed |
| L-2 | Low | Data Protection key ring unencrypted at rest by default | Partly fixed: encrypted with a certificate, required in Production. KMS/HSM open |
| L-3 | Low | Audit integrity key optional | Fixed: required in Production |

### H-1: SSRF through admin-configured outbound URLs (fixed)

Tenant administrators, who don't need platform rights, configure URLs that the server then fetches itself:

- webhook endpoints;
- OIDC identity-provider discovery, token and JWKS URLs;
- SAML metadata URLs.

Validation allowed any host, and plain `http` to loopback. A tenant admin could therefore make the API call
`http://169.254.169.254/` (cloud instance credentials), `http://localhost:<port>` or other internal services.
Webhook delivery logs and discovery errors gave an attacker feedback on what was reachable.

**Fix:** `OutboundHttp.CreateHandler` (BuildingBlocks) is now the primary handler for the webhook and federation
HTTP clients.

- It resolves the host at connect time and connects only to public addresses. Loopback, RFC 1918, CGNAT,
  link-local (including metadata endpoints), multicast, documentation, ULA and NAT64 ranges are refused, as are
  IPv4-mapped forms. Because the check happens at connect time, DNS rebinding can't get around it.
- Redirects are not followed.
- `OutboundHttp:AllowPrivateNetworks=true` turns the check off. It is on in `appsettings.Development.json`, so
  local IdPs keep working in development.

Tests: `OutboundHttpTests` (21 cases).

Note: if outbound traffic goes through an egress HTTP proxy, the check applies to the proxy's address, so the proxy
must enforce the same destination policy.

### M-1: No HSTS (fixed)

Responses never carried `Strict-Transport-Security`, so a first visit over plain HTTP could be downgraded.

**Fix:** HTTPS requests now get `Strict-Transport-Security: max-age=31536000`. HTTPS is detected through
`X-Forwarded-Proto` when TLS ends at a proxy, which needs `ForwardedHeaders:KnownProxies` set. Test:
`SecurityTests.Responses_carry_security_headers_and_https_gets_hsts`.

### M-2: UI proxies dropped the original scheme (fixed in IdentityPlatform.ui)

Both nginx templates set `X-Forwarded-Proto $scheme`. Behind a TLS load balancer that is `http`, so the API treated
browser traffic as plain HTTP: SSO and antiforgery cookies lost `Secure`, and HSTS was never sent.

**Fix:** the templates pass on an incoming `X-Forwarded-Proto` and fall back to `$scheme` only when there is none.

### L-1: Server software disclosed (fixed)

The API sent `Server: Kestrel` and nginx sent its version.

**Fix:** Kestrel `AddServerHeader = false`, and `server_tokens off` in both nginx templates.

### L-2: Data Protection key ring is not encrypted at rest by default (partly fixed)

The key ring protects realm signing keys, TOTP secrets, IdP secrets and cookies. With only `DataProtection:KeysPath`
set, it is stored unencrypted on the volume (startup logs "No XML encryptor configured").

ADR 0003 already requires a KMS/HSM. This is a release gate: configure `ProtectKeysWith…` (Azure Key Vault, AWS
KMS or a certificate) or a KMS-backed key store before production, and restrict access to the volume.

**Update, 2026-12-26:** `DataProtection:CertificatePath` encrypts the key ring, including keys that already exist, and
Production doesn't start without it. Copies of the volume and backups no longer reveal the keys. The certificate is on
the same server as the key ring, so moving it into a KMS/HSM stays a release gate.

### L-3: Audit integrity key is optional (fixed)

Without `Audit:IntegrityKey`, the audit chain falls back to SHA-256, so anyone with database write access could
rebuild it. `GET /api/v1/platform/audit-events/verify` reports this as `keyed: false`. This is a release gate: set the
key from the secret store.

**Update, 2026-12-26:** Production doesn't start without the key, and the production compose file sets it.

## Controls verified (no finding)

- **Dependencies:**
  - `dotnet list package --vulnerable --include-transitive`: none.
  - `npm audit` on the UI workspace: 0 vulnerabilities.
  - Packages are on the latest .NET 10 patch (10.0.16, Npgsql 10.0.4). The only deprecated package is xunit v2,
    which is test-only.
- **XML (SAML):** DTDs prohibited, no resolver, size limits; XXE and billion-laughs payloads are refused.
- **Tokens:**
  - Access token validation pins `RS256` and requires signed tokens (no `none` or HMAC confusion).
  - Audience and issuer are checked.
  - Refresh tokens rotate and detect reuse.
  - Codes are single use, bound to the redirect URI and checked against PKCE.
- **Redirects:** exact `redirect_uri` and `post_logout_redirect_uri` matching. Logout without a valid hint asks for
  confirmation.
- **Secrets:** client secrets, codes and refresh tokens are stored as SHA-256. Comparisons are constant-time.
  Secrets are never logged or written to audit details.
- **Brute force:**
  - Per-realm lockout for passwords and TOTP.
  - Per-IP rate limiting on every anonymous protocol POST (login, token, introspection, registration, password
    reset, broker, SAML, SCIM, UMA).
  - Login errors don't reveal whether a user exists.
- **CSRF and clickjacking:** antiforgery tokens on hosted forms, `SameSite=Strict` cookies, CSP with
  `frame-ancestors 'none'`, `X-Frame-Options: DENY`.
- **Authorization:**
  - Every `/api/**` endpoint requires authorization. A new test enumerates all routes, so a route added without it
    fails CI.
  - Tenant-scoped routes return 404 for a realm of another tenant.
  - SCIM needs a confidential client with the `scim` scope.
- **Injection:** no raw SQL. SCIM filters are parsed into EF expressions.
- **Errors:** Production answers with ProblemDetails and no stack traces or exception details.
- **Container:** runs as the non-root `app` user.
- **Audit:** append-only (database trigger) and tamper-evident (HMAC chain), from IP-056.

## Release gates still open

1. A penetration test by an external party against staging, focused on OIDC, SAML and broker flows and on
   multi-tenant isolation. Close every critical and high finding before go-live.
2. A DAST baseline (OWASP ZAP) against staging in CI.
3. The key ring certificate (L-2) moved into a KMS/HSM.
4. `ForwardedHeaders:KnownProxies` set to the real proxy addresses.
