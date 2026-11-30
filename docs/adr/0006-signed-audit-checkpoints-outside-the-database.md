# ADR 0006: Signed audit checkpoints outside the database

- Status: accepted
- Date: 2026-10-30
- Extends: NFR-06 and VS-012 ("hash-chained, append-only, verify command")
- Implemented in: `packages/audit/` (VS-012 review fixes)

## Context

A SHA-256 hash chain in `audit_log`, plus a trigger that rejects `UPDATE`, `DELETE` and `TRUNCATE`, detects a changed or removed record in the middle of the chain. It cannot detect three attacks by someone with owner or superuser rights on the database, who can disable the trigger:

- deleting the newest records (the tail),
- emptying the table,
- rewriting every record with recomputed hashes.

In each case the remaining chain is consistent with itself. A bank's internal audit and FINMA expect evidence that does not depend on trusting the database administrators.

## Decision

- `vs-audit checkpoint` signs the current head: `{"kind":"checkpoint","chainId","seq","hash","at","mac"}` with `mac = HMAC-SHA256(key, canonical_json({chainId, seq, hash, at}))`.
- The **key** comes from the secrets provider (`VIBESOAR_AUDIT_CHECKPOINT_KEY_REF`, at least 32 bytes), never from the database.
- The **checkpoint file** (`VIBESOAR_AUDIT_CHECKPOINT_FILE`, mode 0600, fsync on every append) lives outside the database. `--target` also sends each checkpoint to the SIEM. Every `vs-audit export` ends with a checkpoint of its last record, so the SIEM holds independent anchors.
- `vs-audit verify` checks every checkpoint in the file and any `--anchor seq:hash`. It fails when the head is behind a checkpoint, a checkpointed record differs, or a checkpoint is malformed, wrongly signed or from another chain. Without checkpoints it warns that tail removal cannot be detected.
- The genesis hash binds the deployment's chain id (`VIBESOAR_AUDIT_CHAIN_ID`), so a chain from another deployment cannot be passed off as this one.

An HMAC was chosen over an asymmetric signature because the key already lives in the bank's secrets provider and the verifier is the same tool. Anyone who can verify can also sign, so the key must be readable only by the audit writer and the auditors' verification job, not by database administrators.

## Consequences

- Operations must schedule `vs-audit checkpoint` (for example hourly), protect the file from database administrators, and back it up separately from the database (runbook, section 7).
- **A restore from backup fails `verify` by design** whenever the checkpoints are newer than the backup. The runbook describes how to verify against the checkpoints the backup covers and how to record the gap.
- Checkpoints carry no key id. Each key version therefore gets its own checkpoint file, and old keys must stay available for verification for the retention period (runbook, section 8.1).
- The checkpoint file and the SIEM become part of the audit evidence and need the same retention as the audit log (default 10 years).
