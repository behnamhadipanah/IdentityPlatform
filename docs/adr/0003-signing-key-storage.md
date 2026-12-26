# ADR 0003: Encrypt realm signing keys with ASP.NET Core Data Protection behind an HSM-ready abstraction

- Status: Proposed
- Date: 2026-12-19

## Context

Security baseline: private keys must not sit in Git, images, logs or a plain database column; rotation must exist
from day one; storage should be compatible with a KMS/HSM later.

## Decision

- Each realm has RSA-2048 signing keys (`RS256`). States: Active (signs, published), Passive (published only),
  Retired (not published).
- The private key is stored PKCS#8-encoded and encrypted with Data Protection (`IdentityPlatform.Keys.SigningKey.v1`).
  Only the Keys module can decrypt it; other modules receive `SigningCredentials` through `IRealmKeyStore`.
- The Data Protection key ring is persisted to `DataProtection:KeysPath`. Production must protect the key ring with
  a KMS/HSM (`ProtectKeysWith…`) or replace `IRealmKeyStore` with a KMS-signing implementation.
- `DataProtection:CertificatePath` (a PEM file) encrypts the key ring at rest. Keys stored before it was set are
  encrypted at the next start, and `DataProtection:PreviousCertificatePaths` keeps older certificates for decryption.
  Production doesn't start without it, unless `DataProtection:AllowUnprotectedKeys=true`. This protects copies of the
  volume and backups, but not a server that also holds the certificate; that needs the KMS/HSM.
- The API doesn't start when a key in the ring can't be decrypted. Otherwise a wrong certificate would replace every
  realm signing key without anyone noticing.
- If an active key can no longer be decrypted (lost key ring), it is demoted to Passive, a new key is created and
  an `key.unreadable_replaced` audit event and error log are written.

## Consequences

- Losing the Data Protection key ring invalidates the ability to sign with existing keys (tokens already issued keep
  validating because public keys stay published). The same key ring encrypts SSO cookies.
- Moving to an HSM later means a new `IRealmKeyStore` implementation; callers do not change.
