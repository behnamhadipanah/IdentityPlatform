# Release readiness and runbooks

This page covers how to release, how to roll back, what is monitored, and what to do when an alert fires. Related
pages:

- [Backup, restore and DR](backup-and-restore.md)
- [Performance, SLOs and capacity](performance.md)
- [Security assessment](../security/assessment-2026-12.md)

## Release checklist (go-live gate)

Configuration and secrets:

- [ ] `IdentityPlatform:PublicBaseUrl` is the public https origin. TLS terminates at the proxy, and
      `ForwardedHeaders:KnownProxies` lists the proxy addresses.
- [ ] Secrets come from the secret store, never from the image or Git:
      - bootstrap admin credentials (rotate or remove them after the first start);
      - `Audit:IntegrityKey` (base64, at least 32 bytes);
      - SMTP credentials;
      - the connection string.
- [ ] The Data Protection key ring is persisted, shared by all instances, and protected by a KMS/HSM (ADR 0003,
      finding L-2). Until then `DataProtection:CertificatePath` encrypts it, and the certificate is backed up apart from
      the database and the key ring.
- [ ] `OutboundHttp:AllowPrivateNetworks` is unset (false). `RateLimiting:*` is sized for real traffic.
- [ ] `instances × Maximum Pool Size` is below PostgreSQL `max_connections` minus a reserve, or PgBouncer is in
      front.

Data protection:

- [ ] PITR (WAL archiving) is on, daily `backup.sh` runs, and a restore drill on a production-sized copy has passed
      and been recorded.

Monitoring:

- [ ] `OTEL_EXPORTER_OTLP_ENDPOINT` points at the collector.
- [ ] The Prometheus rules in `ops/monitoring/alerts.yml` are loaded and routed to on-call.
- [ ] `verify-audit.sh` runs hourly.

Testing:

- [ ] A load test at expected peak has passed on staging, with k6 on a separate machine.
- [ ] The external penetration test and the DAST baseline have no open critical or high findings.

Release:

- [ ] Release notes list the migrations, and none is marked `[DestructiveMigration]`, or the rollback plan says
      "restore".

## Deploying a release

Images are immutable and tagged with the version. `service_version` in telemetry shows the running build.

1. **Before:** CI is green. That covers unit and integration tests, the migration-safety test, the restore drill
   and the docker build. Take an on-demand backup with `ops/backup/backup.sh` and note the audit anchor from
   `manifest.txt`.
2. **Migrations:** they are applied at startup by default (`Database:MigrateOnStartup=true`), and EF Core takes a
   lock so that several instances don't migrate at once. For tighter control:
   - set `Database:MigrateOnStartup=false`;
   - run `dotnet ef migrations script --idempotent` per module, review the SQL, and apply it as a separate step
     before rolling out.
3. **Roll out:** use a rolling or blue-green rollout with readiness on `GET /health/ready` (checks PostgreSQL) and
   liveness on `GET /health/live`. Keep at least one old instance until the new ones are ready.
4. **Verify for 15 minutes:**
   - the error rate and token or login p95 are within SLO on the dashboards;
   - `GET /api/v1/platform/audit-events/verify` returns `valid: true`;
   - one realm's discovery document and JWKS load;
   - a client_credentials token works;
   - an admin can sign in to the console.
5. **If verification fails:** roll back (next section) rather than fix forward, unless the fix is trivial and
   already tested.

## Rollback

Migrations must be **expand-only**: add tables, columns and indexes, and never drop or rename in the same release
that stops using them. `MigrationSafetyTests` fails the build for any drop or rename that isn't marked
`[DestructiveMigration("reason")]`.

That gives two cases:

- **No destructive migration in the release (the normal case).** Redeploy the previous image tag. The previous
  release runs fine against the expanded schema. Leave the new migrations in place, and the next release applies
  nothing twice.
- **The release contains a `[DestructiveMigration]`.** The old image can't run against the new schema. Rollback means:
  1. stop the API;
  2. restore the pre-release backup or PITR point (see backup-and-restore.md);
  3. deploy the previous image.

  Writes since the release are lost, which is why destructive "contract" migrations ship alone, in a quiet window,
  after a release that already stopped using the old shape.

UI images (IdentityPlatform.ui) are static and roll back by redeploying the previous tag. Keep the login app version
compatible with the API's JSON login steps.

## Monitoring

Telemetry goes over OpenTelemetry (OTLP): traces, and metrics from ASP.NET Core, HttpClient, Npgsql, the runtime
and the `IdentityPlatform` meter. `ops/monitoring` has:

- the collector config (OTLP in, Prometheus out);
- the Prometheus config;
- the alert rules, checked with `promtool` and evaluated against live data;
- a compose overlay: `docker compose -f docker-compose.yml -f ops/monitoring/docker-compose.monitoring.yml up`.

Key series:

| Series | Use |
| --- | --- |
| `http_server_request_duration_seconds` (by `http_route`, `http_request_method`, `http_response_status_code`) | Latency and error SLOs |
| `identityplatform_audit_events_total` (by `action`, `outcome`) | Logins, token issuance, failures, replays, key events |
| `identityplatform_audit_append_duration_seconds` | Audit chain lock contention |
| `db_client_connection_count` / `db_client_connection_max` | PostgreSQL pool use per instance |
| `identityplatform_rate_limited_total` (by `policy`) | Rate-limit refusals |
| `identityplatform_webhook_deliveries_total` (by `result`) | Webhook health |
| `identityplatform_maintenance_purged_total` (by `kind`) | Expired data purge is running |
| `dotnet_*`, `process` CPU and memory | Saturation and leaks |

Logs are structured, and every response carries `X-Correlation-ID`, which is also stored on audit events. Use it to
join a user report, the logs and the audit trail.

## Runbooks

### API down or not ready

Alert: `IdentityPlatformNoTraffic`.

1. Check `GET /health/live` and `/health/ready` on each instance:
   - Live but not ready means PostgreSQL is unreachable: see the next step.
   - Not live: check the container logs for startup failures. The usual causes are a migration error, an invalid
     `Audit:IntegrityKey` (required in Production and validated at start), an unreachable key ring path, or a missing or
     wrong key ring certificate.
2. PostgreSQL: check that it is up, that the credentials work, and that `max_connections` isn't exhausted.
3. If it started after a deploy, roll back.

### High error rate

Alert: `IdentityPlatformHighErrorRate`.

1. Group 5xx by `http_route` to find the endpoint.
2. Find the exceptions in the logs by correlation ID.
3. Look for a recent deploy (`service_version`), config change or dependency outage (PostgreSQL, SMTP, an external
   IdP).
4. If the errors started with a deploy, roll back.

### Slow responses

Alerts: `IdentityPlatformTokenLatencyHigh`, `IdentityPlatformLoginLatencyHigh`,
`IdentityPlatformAuditChainContention`.

1. **CPU saturated** (login is password hashing): scale out instances. One 4 vCPU instance handles about 25
   logins/s.
2. **Database:** check `db_client_operation_duration_seconds`, PostgreSQL CPU, locks and slow queries
   (`pg_stat_statements`).
3. **Audit contention** (append p95 above 50 ms): check `pg_stat_activity` for `Lock:advisory` waits. Short-term,
   reduce write amplification. Long-term, see performance.md finding 3.

### Database connections exhausted

Alert: `IdentityPlatformDbPoolNearlyFull`; "too many clients" errors.

1. Confirm `instances × Maximum Pool Size` against `max_connections`. Lower the pool size or add PgBouncer.
2. Look for long-running transactions:
   `SELECT pid, state, xact_start, query FROM pg_stat_activity ORDER BY xact_start`.

### Rate-limit spikes

Alert: `IdentityPlatformRateLimiting`.

1. Group by `policy`, then find the client IPs in the proxy logs.
2. For an attack, block at the edge (WAF) and keep the limits.
3. For a legitimate client behind a shared IP, check that forwarded headers are configured. Without `KnownProxies`
   every user looks like the proxy's IP.

### Login failure spike

Alert: `IdentityPlatformLoginFailureSpike`.

1. Look at `login.failure`, `login.otp_failure` and `login.passkey_failure` audit events by realm and IP.
2. **Credential stuffing:** per-realm lockout and the rate limit are already active. Block the offending IPs at the
   edge, consider requiring MFA for the realm, and tell the tenant.
3. **Everyone fails:** suspect an external dependency (federated IdP down) or a broken release.

### Token replay detected

Alert: `IdentityPlatformTokenReplay`.

1. Find the audit event (`token.refresh_reuse_detected` or `token.code_replay`) and its user and client.
   The refresh token family has already been revoked.
2. End the user's sessions with `DELETE …/users/{id}/sessions` and ask the user to sign in again.
3. Treat repeated replays for one client as a possible leak in that client application. Tell its owner.

### Webhook deliveries failing

Alert: `IdentityPlatformWebhookFailures`.

1. Check `…/webhooks/{id}/deliveries` for `lastError`. Deliveries retry with backoff.
2. An "Outbound request … refused" error means the URL resolves to a private address. Fix the URL. Allow private
   networks only if the receiver is internal by design.
3. Disable a webhook that keeps failing (`POST …/webhooks/{id}/disable`) and tell the tenant.

### Audit chain invalid

Raised by `verify-audit.sh` exiting non-zero.

1. Treat this as a security incident: preserve the database (snapshot) and the logs.
2. `firstInvalidSequence` and `reason` show where and how the chain breaks:
   - "changed": an event was edited;
   - "sequence": events were removed or inserted;
   - a shorter chain than the anchor: the tail was cut.
3. Compare against the last backup's events and `manifest.txt` anchor to recover the original rows. Find out who had
   table-owner access, since the trigger can only be bypassed by the owner.
4. Don't change `Audit:IntegrityKey` during the investigation. The whole chain is verified with one key, so after a
   change every older event fails verification, and there is no supported way to rotate the key yet.

### Signing key compromise or rotation

1. Rotate: `POST …/realms/{realmId}/keys/rotate`. The new key signs right away. The old key stays published, so
   tokens it issued keep validating until they expire.
2. **Compromise:** retire the key at once (`POST …/keys/{kid}/retire`). Tokens signed by it stop validating. Revoke
   sessions in the realm if needed.
3. Clients that cache JWKS pick up the change on their next refresh.

### Data Protection key ring lost

Alert: `IdentityPlatformSigningKeyUnreadable`.

1. Restore the key ring from backup, since it is backed up with each dump (`dataprotection.tar.gz`), and restart all
   instances with the same ring.
2. If it can't be restored:
   - signing keys have already been replaced automatically (`key.unreadable_replaced`);
   - users must enroll TOTP again;
   - identity provider client secrets must be entered again;
   - everyone signs in again.

   Tell the tenants.

### Restore from backup

Follow [backup-and-restore.md](backup-and-restore.md), Restoring. Afterwards, run the smoke test from "Deploying a
release" step 4, and check the audit chain against the anchor.
