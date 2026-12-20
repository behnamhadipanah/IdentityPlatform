#!/usr/bin/env bash
# Restore drill: backs up the source database, restores it into a scratch database and proves the copy is complete.
#
#   PGHOST/PGPORT/PGUSER/PGPASSWORD/PGDATABASE  source connection (the user needs CREATEDB)
#   DRILL_DATABASE   scratch database (default <source>_restore_drill; dropped and recreated)
#
# Checks: every table has the same row count, the migration histories match, the audit append-only triggers exist,
# the audit sequence is gap-free and ends at the same event. Prints the measured backup and restore times (RTO input).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
source_db="${PGDATABASE:-identityplatform}"
drill_db="${DRILL_DATABASE:-${source_db}_restore_drill}"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

counts() {
  # Exact counts for every table in the module schemas.
  psql -XAt -d "$1" -c "
    SELECT format('SELECT %L || ''|'' || count(*) FROM %I.%I;', table_schema || '.' || table_name, table_schema, table_name)
    FROM information_schema.tables
    WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('pg_catalog', 'information_schema', 'public')
    ORDER BY 1" | psql -XAt -d "$1"
}

migrations() {
  psql -XAt -d "$1" -c "
    SELECT format('SELECT %L || ''|'' || string_agg(\"MigrationId\", '','' ORDER BY \"MigrationId\") FROM %I.__ef_migrations_history;', table_schema, table_schema)
    FROM information_schema.tables WHERE table_name = '__ef_migrations_history' ORDER BY 1" | psql -XAt -d "$1"
}

t0=$(date +%s)
backup="$(PGDATABASE="${source_db}" BACKUP_DIR="${work}" RETENTION_DAYS=0 "${here}/backup.sh")"
t1=$(date +%s)
counts "${source_db}" > "${work}/source.counts"
migrations "${source_db}" > "${work}/source.migrations"

psql -Xq -d postgres -c "DROP DATABASE IF EXISTS \"${drill_db}\""
PGDATABASE="${drill_db}" "${here}/restore.sh" "${backup}"
t2=$(date +%s)

counts "${drill_db}" > "${work}/restored.counts"
migrations "${drill_db}" > "${work}/restored.migrations"

fail=0
diff -u "${work}/source.counts" "${work}/restored.counts" || { echo "FAIL: row counts differ" >&2; fail=1; }
diff -u "${work}/source.migrations" "${work}/restored.migrations" || { echo "FAIL: migration histories differ" >&2; fail=1; }

triggers=$(psql -XAt -d "${drill_db}" -c "SELECT count(*) FROM pg_trigger WHERE tgname IN ('audit_events_append_only', 'audit_events_no_truncate')")
[[ "${triggers}" == "2" ]] || { echo "FAIL: audit append-only triggers missing after restore" >&2; fail=1; }

gaps=$(psql -XAt -d "${drill_db}" -c 'SELECT count(*) - coalesce(max("Sequence"), 0) FROM audit.audit_events')
[[ "${gaps}" == "0" ]] || { echo "FAIL: audit sequence has gaps" >&2; fail=1; }

expected_hash=$(sed -n 's/^audit_last_hash=//p' "${backup}/manifest.txt")
restored_hash=$(psql -XAt -d "${drill_db}" -c 'SELECT coalesce("Hash", '"''"') FROM audit.audit_events ORDER BY "Sequence" DESC LIMIT 1')
[[ "${expected_hash}" == "${restored_hash}" ]] || { echo "FAIL: last audit hash differs" >&2; fail=1; }

tables=$(wc -l < "${work}/source.counts")
rows=$(awk -F'|' '{s+=$2} END {print s+0}' "${work}/source.counts")
size=$(du -h "${backup}/identityplatform.dump" | cut -f1)
psql -Xq -d postgres -c "DROP DATABASE IF EXISTS \"${drill_db}\""

echo "tables=${tables} rows=${rows} dump_size=${size} backup_seconds=$((t1 - t0)) restore_seconds=$((t2 - t1))"
if [[ "${fail}" != "0" ]]; then
  echo "Restore drill FAILED" >&2
  exit 1
fi
echo "Restore drill passed"
