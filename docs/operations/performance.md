# Performance: SLOs, load, stress and soak results

The suite lives in [`loadtests/identityplatform.js`](../../loadtests/identityplatform.js) and uses k6.

## SLOs

These are the k6 thresholds. A `smoke`, `load` or `soak` run fails when any of them is missed.

| Endpoint | SLO (p95) |
| --- | --- |
| Discovery, JWKS | < 100 ms |
| Token: client_credentials, authorization_code, refresh_token | < 300 ms |
| Userinfo | < 150 ms |
| Introspection | < 200 ms |
| Login form submit (password check, session, code) | < 800 ms |
| Whole browser sign-in (page, submit, code exchange, userinfo, refresh) | < 1.5 s |
| Admin user search | < 500 ms |
| Error rate (all requests) | < 1 % |

The availability target is 99.9 % per month for the protocol endpoints, measured from `/health/ready` and the
token endpoint's error rate.

## Workload model

Each profile mixes four kinds of traffic:

- **Logins:** a person signs in with authorization code + PKCE through the hosted login page, calls userinfo, and
  refreshes once.
- **Machines:** a client_credentials token, which a resource server then introspects. Runs at 2× the login rate.
- **Reads:** discovery and JWKS. Runs at 4× the login rate.
- **Admin:** a user search. Runs at 1/5 of the login rate.

Arrival-rate executors keep the offered load fixed, so when the system slows down it shows up as higher latency
rather than as less load.

| Profile | Login rate | Duration | Purpose |
| --- | --- | --- | --- |
| `smoke` | 1/s | 30 s | Check that the script and the deployment work |
| `load` | 10/s (`RATE`) | 3 min (`DURATION`) | Expected peak, about 170 requests/s |
| `stress` | 1 → 60/s | 4 min | Find the knee |
| `soak` | 5/s | 1 h (`DURATION`) | Find leaks, table growth and drift |

## Results (2026-12-20)

**Environment.** One API instance ran in Release with `ASPNETCORE_ENVIRONMENT=Production` and log level Warning,
next to PostgreSQL 17 in Docker. k6 ran **on the same** 4 vCPU / 16 GB machine, so treat these numbers as a lower
bound. The pool was `Maximum Pool Size=100`, PostgreSQL had `max_connections=100`, and the audit hash chain was keyed.

### Load (expected peak, 3 min): passed

31,022 requests (169/s), 0 errors.

| Endpoint | p50 | p95 | p99 |
| --- | --- | --- | --- |
| discovery | 2.3 ms | 4.7 ms | 7.5 ms |
| jwks | 2.0 ms | 4.3 ms | 6.8 ms |
| token client_credentials | 12 ms | 19 ms | 24 ms |
| token authorization_code | 19 ms | 28 ms | 33 ms |
| token refresh | 15 ms | 21 ms | 26 ms |
| userinfo | 7.3 ms | 11.6 ms | 14.4 ms |
| introspect | 4.3 ms | 8.1 ms | 11.6 ms |
| login submit | 81 ms | 123 ms | 139 ms |
| admin users | 9.1 ms | 13.8 ms | 16.1 ms |
| whole sign-in | 136 ms | 184 ms | 199 ms |

At 2× peak (`RATE=20`, 70 s), all SLOs still held, with 0 errors in 24,147 requests. The p95s were:

- login submit: 173 ms
- code exchange: 54 ms
- client_credentials: 41 ms
- whole sign-in: 285 ms

### Stress (ramp to 60 logins/s): knee at about 25 logins/s (about 400 requests/s)

| Time | Offered requests/s | Login submit p95 | Code exchange p95 | Discovery p95 |
| --- | --- | --- | --- | --- |
| 0–2 min (≤ 20 logins/s) | 46 → 290 | 83–131 ms | 20–27 ms | 4–5 ms |
| 2–2.5 min (about 25/s) | 400 | 163 ms | 55 ms | 13 ms |
| 2.5–3 min (about 30/s) | 507 | 3.1 s | 2.5 s | 184 ms |
| 3–4 min (40–60/s) | 550–650 | 8.7–11.7 s | 8.5–11.8 s | 0.8–1 s |

There were no HTTP errors in 89,222 requests. Past the knee the system queues instead of failing: latency grows,
and k6 dropped 4,047 iterations that it could not start.

### Soak (half peak, 10 min here; run at least 1 h before go-live): passed

- 51,676 requests (86/s) with 0 errors. Login submit p95 stayed between 75 and 112 ms, with no drift.
- API memory (RSS) stayed flat at about 265 MB after warm-up, and idle database connections fell back to 5.
- The database grew by about 0.9 MB/min, from audit events, codes, refresh tokens and sessions. That growth led to
  finding 4 below.

## Bottlenecks and actions

1. **CPU, mainly password hashing.** At the knee the API used about 250 % CPU, k6 took the rest of the 4 cores, and
   PostgreSQL used about 60 %. Login submit is the costliest request at about 80 ms, most of it PBKDF2-HMAC-SHA512,
   which is slow on purpose. Discovery slowed down at the same moment as logins, so the cause is CPU saturation,
   not one slow query.
   **Action:** scale out horizontally (the API is stateless apart from the shared Data Protection key ring). Plan for
   about 25 logins/s per 4 vCPU instance, and keep the per-IP rate limit so password guessing can't use up the CPU.
2. **Database connections.** All modules share one Npgsql pool per instance. Under stress the pool reached 100
   connections, which equals PostgreSQL's `max_connections`, and other clients were refused ("too many clients").
   **Action:** keep `instances × Maximum Pool Size` below `max_connections` minus a reserve for operations. For
   example, use `Maximum Pool Size=40` with 2 instances and `max_connections=100`, or put PgBouncer in transaction
   mode in front. Alert at 80 % of `max_connections`.
3. **The audit chain is serialized.** Every audited request, such as a login or a token issuance, holds a
   cluster-wide advisory lock for a few milliseconds. At 2× peak, up to 6 backends were seen waiting on
   `Lock:advisory`. It wasn't the limit in these runs, but it caps the cluster at a few hundred audited events/s.
   **Action:** watch PostgreSQL's `Lock:advisory` wait count. If it becomes the limit, append in batches through an
   in-process channel (one lock per batch), or keep one chain per tenant.
4. **Expired rows were never removed (fixed in this change).** Authorization codes, refresh tokens, tickets, SAML
   replay entries and SSO sessions grew with every sign-in. A new `ExpiredDataPurger` hosted service now deletes
   them in batches once they are past expiry plus a grace period. Settings:
   - `Maintenance:PurgeIntervalMinutes` (default 15)
   - `Maintenance:PurgeGraceHours` (default 24)
   - `Maintenance:PurgeBatchSize` (default 5000)

   Consumed refresh tokens are kept until they expire, because reuse detection needs them.
5. **Still growing, by design.** Audit events are append-only, so archive old partitions to cold storage under a
   retention policy. Webhook delivery history needs a retention job once its retention period is decided.

## Running it

```bash
# Target: raise the per-IP protocol rate limit, since every virtual user comes from one IP.
RateLimiting__ProtocolPermitsPerMinute=1000000 dotnet run --project src/Host/IdentityPlatform.Api ...

k6 run -e PROFILE=load -e BASE_URL=http://localhost:8080 -e ADMIN_CLI_SECRET=... loadtests/identityplatform.js
k6 run -e PROFILE=load -e RATE=20 -e DURATION=10m ...   # 2× peak for 10 min
k6 run -e PROFILE=stress ...
k6 run -e PROFILE=soak -e DURATION=4h ...
```

`setup()` creates a fresh tenant named `load…` with `USERS` users (default 50) and the clients it needs. Never point
the suite at production. Run it against a staging copy sized like production, with k6 on its own machine, and update
the tables above.
