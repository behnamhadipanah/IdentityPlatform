# Backup, restore and disaster recovery

This page covers what to back up, how to back it up and restore it, the recovery objectives, and the drill that
proves a restore works. Scripts live in [`ops/backup`](../../ops/backup).

## What holds state

| State | Where | If it is lost |
| --- | --- | --- |
| All module data: tenants, realms, clients, users, credentials, roles, sessions, tokens, keys, audit, webhooks, federation | PostgreSQL, one schema per module | Everything. This is the main backup. |
| Data Protection key ring | `DataProtection:KeysPath` (volume `dataprotection-keys` in compose), or the KMS/HSM that protects it | Realm signing keys can't be decrypted, so new keys are created and the old ones become passive (ADR 0003). TOTP enrollments, identity-provider secrets and SSO cookies can't be read either, so users must enroll MFA again and sign in again. `DataProtection:CertificatePath` encrypts it at rest. |
| Key ring certificate (`DataProtection:CertificatePath`) | secret store | The key ring can't be decrypted: same effect as losing the key ring. Keep it in the secret store with its own backup; never next to the database backup. |
| `Audit:IntegrityKey` | secret store | The audit chain can no longer be verified as keyed. Keep it in the secret store with its own backup; never in the database backup. |
| Bootstrap and SMTP secrets, `appsettings` overrides | secret store, deployment config | Re-create from the secret store. |

Redis and RabbitMQ are not used for durable state today (the webhook outbox is in PostgreSQL), so they need no backup.

## Strategy

There are two layers:

1. **Continuous: point-in-time recovery (PITR).** Use WAL archiving to object storage, either with pgBackRest or
   WAL-G, or with the managed PostgreSQL's PITR. Take a base backup daily and keep 14 days of WAL. This sets the RPO.
2. **Daily: logical dumps.** `ops/backup/backup.sh` (pg_dump custom format) covers portability, single-schema
   restores, and protection against a corrupted physical backup. Keep 14 daily and 8 weekly dumps, in another region
   or account from the primary.

The Data Protection key ring is backed up with every dump (`DATAPROTECTION_DIR`). It is encrypted, so
restoring it also needs the certificate that encrypted it, which the backup doesn't contain.

## Recovery objectives

| Objective | Target | Basis |
| --- | --- | --- |
| RPO with PITR | ≤ 5 minutes | `archive_timeout = 60s`; WAL is shipped at least every minute. |
| RPO with logical dumps only | ≤ 24 hours | Daily `backup.sh`. Run it more often if PITR isn't available. |
| RTO | ≤ 1 hour | Restore time (below) plus provisioning, DNS and a smoke test. |

Restore time measured with `restore-drill.sh` on the development container (PostgreSQL 17, local disk):

| Database | Rows | Dump | Backup | Restore |
| --- | --- | --- | --- | --- |
| Integration-test data | 10,359 | 1.4 MB | 1 s | < 1 s |
| Same plus 2,000,000 audit events | 2,010,359 | 115 MB (787 MB on disk) | 11 s | 9 s |

Restore time grows about linearly with size, at roughly 80 MB of database per second on that machine. Run the
drill against a production-sized copy on the production instance class, and record the result here before go-live.

## Taking a backup

```bash
PGHOST=db PGUSER=identityplatform PGPASSWORD=... PGDATABASE=identityplatform \
BACKUP_DIR=/backups DATAPROTECTION_DIR=/var/lib/identityplatform/dataprotection RETENTION_DAYS=14 \
ops/backup/backup.sh
```

The script:

- Writes `/backups/<UTC timestamp>/` containing `identityplatform.dump`, `dataprotection.tar.gz`, `manifest.txt` and
  `SHA256SUMS`.
- Uses a `.partial` folder, so a failed run never looks like a good backup.
- Checks that the dump can be listed.
- Prunes backups older than the retention period.
- Exits non-zero on any failure, so alert on that.

`manifest.txt` records the last audit `Sequence` and `Hash`, which serve as the anchor for the audit chain (see README,
Security notes).

The pg_dump major version must be the same as the server's or newer. Run the scripts from the matching image if you
need to, for example `docker run --rm --network host -v $PWD/ops/backup:/ops postgres:17-alpine bash /ops/backup.sh`.

## Restoring

1. Stop the API, or scale it to zero, so nothing writes during the restore.
2. Choose the restore point:
   - For PITR, restore the base backup and replay WAL to the target time.
   - For a dump, run:

   ```bash
   PGDATABASE=identityplatform DATAPROTECTION_DIR=/var/lib/identityplatform/dataprotection \
   ops/backup/restore.sh /backups/20261220T020000Z --force
   ```

   `restore.sh` checks the checksums and creates the database if it is missing. It refuses to overwrite existing
   IdentityPlatform schemas without `--force`, and it restores in a single transaction, so a failure leaves nothing
   half-restored.
3. Restore the same Data Protection key ring, and configure the certificate that encrypted it. Without them, see "What holds state" above.
4. Start the API. Startup migrations only apply migrations that are newer than the backup.
5. Smoke test:
   - `GET /health/ready`
   - The OIDC discovery document of one realm
   - A client_credentials token
   - An admin sign-in
   - `GET /api/v1/platform/audit-events/verify` should report `valid: true`, with a `lastSequence` at or past the anchor
     in `manifest.txt`.
6. Tokens issued after the restore point don't exist in the restored database. Refresh tokens issued later fail and
   users sign in again. Consider rotating signing keys if the incident involved key exposure.

## Restore drill

`ops/backup/restore-drill.sh` backs up a database, restores it into a scratch database, and fails unless all of these
hold:

- every table has the same row count;
- every module's migration history is the same;
- the audit append-only triggers are present;
- the audit sequence has no gaps and ends at the same hash as the source.

It prints the measured backup and restore times.

- CI runs it on every pull request, after the integration tests have filled a PostgreSQL service (job `restore-drill`).
- Operations runs it monthly against a copy of production and after any PostgreSQL major upgrade, and records the
  times in the table above.
