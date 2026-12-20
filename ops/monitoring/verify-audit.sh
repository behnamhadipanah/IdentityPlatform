#!/usr/bin/env bash
# Scheduled audit integrity check (run hourly). Fails, so the scheduler alerts, when the chain is invalid, unkeyed,
# or shorter than the last anchor (a cut tail). Stores the new anchor on success.
#
#   IDP_BASE_URL       e.g. https://id.example.com
#   IDP_ADMIN_TOKEN    platform admin bearer token (client_credentials of a dedicated monitoring client)
#   ANCHOR_FILE        where the last sequence/hash pair is kept (default ./audit-anchor), outside the database
set -euo pipefail

anchor_file="${ANCHOR_FILE:-./audit-anchor}"
result=$(curl -fsS -H "Authorization: Bearer ${IDP_ADMIN_TOKEN:?}" "${IDP_BASE_URL:?}/api/v1/platform/audit-events/verify")
read -r valid keyed last_sequence last_hash reason < <(python3 -c '
import json, sys
r = json.load(sys.stdin)
print(str(r["valid"]).lower(), str(r["keyed"]).lower(), r.get("lastSequence") or 0, r.get("lastHash") or "-", (r.get("reason") or "-").replace(" ", "_"))
' <<< "${result}")

[[ "${valid}" == "true" ]] || { echo "AUDIT CHAIN INVALID: ${reason}" >&2; exit 2; }
[[ "${keyed}" == "true" ]] || { echo "Audit chain is not keyed: set Audit:IntegrityKey" >&2; exit 3; }

if [[ -f "${anchor_file}" ]]; then
  read -r anchor_sequence anchor_hash < "${anchor_file}"
  if (( last_sequence < anchor_sequence )); then
    echo "AUDIT CHAIN SHORTER THAN ANCHOR: ${last_sequence} < ${anchor_sequence} (events removed from the end)" >&2
    exit 4
  fi
fi

echo "${last_sequence} ${last_hash}" > "${anchor_file}"
echo "audit chain valid up to ${last_sequence}"
