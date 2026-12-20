#!/usr/bin/env bash
# Logical backup of the IdentityPlatform database (all module schemas) plus, optionally, the Data Protection key ring.
#
#   PGHOST/PGPORT/PGUSER/PGPASSWORD/PGDATABASE  connection (libpq variables)
#   BACKUP_DIR            where backups go (default ./backups)
#   DATAPROTECTION_DIR    key ring directory to include (optional; without it restored signing keys cannot be decrypted)
#   RETENTION_DAYS        delete backups older than this (default 14; 0 keeps everything)
#
# Writes <BACKUP_DIR>/<UTC timestamp>/ with identityplatform.dump (pg_dump custom format), dataprotection.tar.gz and
# SHA256SUMS. Exits non-zero on any failure, so a scheduler can alert on it.
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-./backups}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
PGDATABASE="${PGDATABASE:-identityplatform}"
export PGDATABASE

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
target="${BACKUP_DIR}/${stamp}"
partial="${target}.partial"
mkdir -p "${partial}"
trap 'rm -rf "${partial}"' ERR

started=$(date +%s)
# Custom format: compressed, restorable table by table, and pg_restore can check it with --list.
pg_dump --format=custom --compress=6 --no-owner --no-privileges --file="${partial}/identityplatform.dump"
pg_restore --list "${partial}/identityplatform.dump" > /dev/null

if [[ -n "${DATAPROTECTION_DIR:-}" ]]; then
  tar -C "${DATAPROTECTION_DIR}" -czf "${partial}/dataprotection.tar.gz" .
fi

server_version=$(psql -XAtc "SHOW server_version")
audit_sequence=$(psql -XAtc 'SELECT coalesce(max("Sequence"), 0) FROM audit.audit_events' 2>/dev/null || echo "n/a")
audit_hash=$(psql -XAtc 'SELECT coalesce("Hash", '"''"') FROM audit.audit_events ORDER BY "Sequence" DESC LIMIT 1' 2>/dev/null || echo "")
cat > "${partial}/manifest.txt" <<MANIFEST
created_utc=${stamp}
database=${PGDATABASE}
server_version=${server_version}
audit_last_sequence=${audit_sequence}
audit_last_hash=${audit_hash}
duration_seconds=$(( $(date +%s) - started ))
MANIFEST

(cd "${partial}" && sha256sum -- * > SHA256SUMS)
mv "${partial}" "${target}"
trap - ERR

if [[ "${RETENTION_DAYS}" != "0" ]]; then
  find "${BACKUP_DIR}" -mindepth 1 -maxdepth 1 -type d -name '20*Z' -mtime "+${RETENTION_DAYS}" -exec rm -rf {} +
fi

echo "${target}"
