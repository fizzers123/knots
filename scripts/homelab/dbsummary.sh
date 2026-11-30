#!/usr/bin/env bash
# Counts and the audit chain head of the homelab database (ids and counts only), for
# make homelab-backup and homelab-restore to compare.
#   scripts/homelab/dbsummary.sh [CUTOFF]
# tickets_digest: an MD5 over id, state, priority, team, assignee and classification of
# every work item created at or before CUTOFF (default: all; tickets_cutoff is the newest
# one's creation time), so a restore can tell that the backup's work items are unchanged
# without printing any of them (GP-010).
. "$(dirname "$0")/lib.sh"
load_env
cutoff=${1:-infinity}
case $cutoff in *[!0-9TZ:.+-]* ) [ "$cutoff" = infinity ] || die "dbsummary: bad cutoff" ;; esac
compose exec -T postgres psql -U vibesoar -d vibesoar -tAX -v ON_ERROR_STOP=1 -v cutoff="$cutoff" <<'SQL'
SELECT 'tickets ' || count(*) FROM tickets;
SELECT 'audit_records ' || count(*) FROM audit_log;
SELECT 'audit_head ' || coalesce(max(seq)::text, 'none') FROM audit_log;
SELECT 'audit_head_hash ' || hash FROM audit_log ORDER BY seq DESC LIMIT 1;
SELECT 'alembic ' || version_num FROM alembic_version;
SELECT 'tickets_cutoff ' || coalesce(to_char(max(created_at) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), 'none') FROM tickets;
SELECT 'tickets_digest ' || md5(coalesce(string_agg(concat_ws(':', id, state, priority, assignment_group_id,
         coalesce(assignee_id, '-'), classification), ',' ORDER BY id), ''))
  FROM tickets WHERE created_at <= :'cutoff'::timestamptz;
SQL
