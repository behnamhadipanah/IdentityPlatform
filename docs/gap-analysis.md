# Gap analysis against the Notion plan (2026-12-19)

The repository was empty before this change. Phases refer to "01 — Phases & Dependencies"; task IDs to the
Notion Tasks database (IP-001 … IP-060). "Done (MVP)" means implemented and covered by tests, not production-ready.

| Phase | Area | State | Notes |
| --- | --- | --- | --- |
| 1 | Engineering foundation | Done (MVP) | .NET 10 solution, central package management, Compose (PostgreSQL, Redis, RabbitMQ), Dockerfile, CI workflow, OpenTelemetry (OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set), health checks, ProblemDetails. Redis and RabbitMQ are provisioned but not used yet. |
| 1 | Outbox + integration events | Partial | Realm webhooks with a delivery outbox, HMAC signatures and retries (password events, added 2026-12-19). RabbitMQ integration events between modules not started (IP-009). |
| 2 | Tenant & Realm | Done (MVP) | Tenant administrators (`tenant-admin:{tenantId}` platform-realm role, added 2026-12-20). Lifecycle, settings, issuer from configured base URL, scope validation on every admin route, cross-tenant tests, audit. Custom domains/branding/quotas not started. |
| 3 | Client Registry | Done (MVP) | Public/confidential, exact redirect URIs, grant allowlist, secret shown once + rotation, CORS origins, audiences. |
| 4 | Directory | Done (MVP) | Users, attributes, groups, memberships, search/paging, enable/disable. Deprovision workflow and external identities not started. |
| 5 | Authentication & Session | Partial | Password login, lockout, SSO session (idle/absolute), logout, admin session revocation. Self-registration, email verification, password reset, TOTP MFA, step-up (acr) and passkeys (WebAuthn, passwordless or second step) added 2026-12-19. Not started: other required actions, attestation/metadata policies. |
| 6 | Key Management | Done (MVP) | Per-realm RSA keys, rotation, retire, encrypted at rest. KMS/HSM integration not started. |
| 6 | OAuth2/OIDC | Done (MVP) | See ADR 0002. Conformance suite not yet run. |
| 7 | Angular (Admin/Account/Login) | Not started | Needs a separate UI repository. A minimal server-rendered login page exists. |
| 8 | Authorization & UMA | Partial | Realm roles assigned to users and confidential clients, `roles` claim. Client roles, composite roles, group roles, ABAC policies and UMA not started. |
| 9 | Federation & SAML | Not started | |
| 10 | SCIM | Not started | |
| 11 | Production readiness | Not started | Backups, DR, load/security testing, dashboards, runbooks. |

## Known gaps to schedule next

1. More webhook event types (login, register, admin events) and webhook secret rotation.
2. Outbox + RabbitMQ for audit/integration events; Redis for rate-limit/session caching across instances.
3. Expired code/refresh/session clean-up job.
4. OpenID conformance run and report.
5. Angular workspace (separate repository).
