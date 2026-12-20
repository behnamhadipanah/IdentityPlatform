#!/usr/bin/env bash
# Restores a backup made by backup.sh.
#
#   restore.sh <backup dir> [--force]
#
#   PGHOST/PGPORT/PGUSER/PGPASSWORD  connection; PGDATABASE is the database to restore INTO (created if missing)
#   DATAPROTECTION_DIR               where to unpack the key ring (optional)
#
# Refuses to restore into a database that already has IdentityPlatform schemas unless --force is given, in which case
# those schemas are dropped first. Stop the API (or point it elsewhere) before restoring.
set -euo pipefail

backup="${1:?usage: restore.sh <backup dir> [--force]}"
force="${2:-}"
: "${PGDATABASE:?set PGDATABASE to the database to restore into}"
schemas=(tenancy clients directory access_control sessions keys protocol audit events federation)

(cd "${backup}" && sha256sum -c SHA256SUMS > /dev/null)

if ! psql -XAtd postgres -c "SELECT 1 FROM pg_database WHERE datname = '${PGDATABASE}'" | grep -q 1; then
  createdb "${PGDATABASE}"
fi

existing=$(psql -XAtc "SELECT count(*) FROM information_schema.schemata WHERE schema_name IN ($(printf "'%s'," "${schemas[@]}" | sed 's/,$//'))")
if [[ "${existing}" != "0" ]]; then
  if [[ "${force}" != "--force" ]]; then
    echo "Database ${PGDATABASE} already holds IdentityPlatform data; pass --force to replace it." >&2
    exit 2
  fi
  for schema in "${schemas[@]}"; do
    psql -Xq -v ON_ERROR_STOP=1 -c "DROP SCHEMA IF EXISTS ${schema} CASCADE"
  done
fi

started=$(date +%s)
# Single transaction: a failed restore leaves nothing behind.
pg_restore --no-owner --no-privileges --exit-on-error --single-transaction --dbname="${PGDATABASE}" "${backup}/identityplatform.dump"

if [[ -n "${DATAPROTECTION_DIR:-}" && -f "${backup}/dataprotection.tar.gz" ]]; then
  mkdir -p "${DATAPROTECTION_DIR}"
  tar -C "${DATAPROTECTION_DIR}" -xzf "${backup}/dataprotection.tar.gz"
fi

echo "Restored ${backup} into ${PGDATABASE} in $(( $(date +%s) - started ))s"
