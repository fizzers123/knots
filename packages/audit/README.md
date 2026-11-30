# vibesoar-audit

The hash-chained, append-only audit trail (NFR-06): the writer that turns outbox events into `audit_log` records, the verifier, the exporters and the `vs-audit` CLI. The auditor endpoints and the read-access helper for API modules live in `apps/api/src/vibesoar_api/audit/`.

## Records and the chain

Each record has `seq`, `at`, `actorId`, `action`, `resource`, `outcome` (`success` | `denied` | `failure`), `sourceIp`, `details`, `prevHash` and `hash`.

- `hash = SHA-256(canonical_json(body))`, hex encoded. `body` holds every field except `hash`, including `prevHash`.
- Canonical JSON: keys sorted, no whitespace, UTF-8, integral floats written as integers, NaN and infinity rejected. `at` is UTC, RFC 3339 with six fractional digits and `Z`.
- The first record's `prevHash` is `SHA-256("vibesoar-audit:" + chain id)`, where the chain id is set once per deployment (`VIBESOAR_AUDIT_CHAIN_ID`, never change it). `seq` starts at 1 and has no gaps.
- `verify` walks the chain from seq 1 and reports the first broken link: `seq_gap` (a record is missing or out of order), `prev_hash_mismatch` (the record does not point at its predecessor, for example because the predecessor was rewritten together with its hash), `hash_mismatch` (the content no longer matches the stored hash) or `malformed` (the row cannot be read as a record).

## Signed checkpoints

The chain alone cannot show that the newest records were deleted, the table was emptied, or everything was rewritten with recomputed hashes by someone with owner rights. Checkpoints close that gap:

- A checkpoint is `{"kind":"checkpoint","chainId","seq","hash","at","mac"}`, with `mac = HMAC-SHA256(key, canonical_json({chainId, seq, hash, at}))`. The key comes from the secrets provider (`VIBESOAR_AUDIT_CHECKPOINT_KEY_REF`, at least 32 bytes; the development provider reads `VIBESOAR_AUDIT_SECRETS_FILE`), never from the database.
- `vs-audit checkpoint` signs the current head and appends it to `VIBESOAR_AUDIT_CHECKPOINT_FILE` (mode 0600, fsync), outside the database, and with `--target` also sends it to the SIEM. Schedule it (for example hourly) and protect the file from database administrators.
- Every `vs-audit export` ends with a checkpoint of its last record (a filtered export: of its range's end), so the SIEM holds independent anchors.
- `vs-audit verify` checks every checkpoint in the configured file (or `--checkpoints FILE`) and any `--anchor seq:hash`. It fails (exit 1) when the head is behind a checkpoint, a checkpointed record differs, or a checkpoint is malformed, wrongly signed or from another chain. A configured but missing file is exit 2. Without checkpoints it warns that tail removal cannot be detected.

## Writer

`vibesoar_audit.writer.append_pending(session)` consumes outbox rows where `audit_processed_at IS NULL`, appends one record per event and marks the row, all in the caller's transaction:

- It switches to the `audit_append` role with `SET LOCAL ROLE` (restored afterwards; `role=None` keeps the login role) and serialises writers with a transaction-scoped advisory lock, so `seq` stays gapless. Run it in READ COMMITTED.
- Mapping: `action` = event type, `resource` = `<aggregateType>:<aggregateId>`, `actorId` = actor, `details` = event id, outbox id, `occurredAt`, aggregate and the payload. Values longer than their column are cut and listed in `details.truncated`.
- Payloads are scrubbed before they are chained (NFR-07, NFR-08): keys ending in `Md` or `Html` (free text such as `textMd`, `previousTextMd`, `descriptionMd`), `cid`, `iban`, `body`, `text`, `content` and every key containing `password`, `secret`, `token`, `apikey`, `credential`, `authorization`, `cookie` or `privatekey` are dropped at any depth. `details.droppedKeys` counts them and `details.droppedKeyPaths` names up to 20.
- An event may carry audit-only metadata in `payload.audit`: `{"outcome": "denied", "sourceIp": "198.51.100.9"}`. Invalid values fall back to `success` and no IP. The key is removed from the stored payload.
- `append_all(session)` drains the outbox in batches. The worker should call it periodically (or `vs-audit append`).

### The follow loop (`vs-audit append --follow`)

`vibesoar_audit.follow` runs the writer for the CLI. One append is one transaction (records and marks together), so running it again after a failure never chains an event twice and never loses one.

- `append_once(engine, ...)` retries a transient error, a deadlock (`40P01`), serialization failure (`40001`), lock timeout (`55P03`) or lost connection (SQLSTATE class `08`, `57P01` to `57P03`, an invalidated connection), with jittered exponential backoff (6 attempts with `--follow`, 3 without). Other errors are raised (one-shot `vs-audit append` exits 2 as before).
- `follow(engine, ...)` never exits on a database error. It writes one JSON line per failure to stderr (`audit.append_retry`, `audit.append_failed` with `reason`, `error` (class name) and `failed_passes`; `audit.append_recovered` once it works again), never payload values, and backs off up to 30 s.

The audit writer cannot deadlock with the activity consumer: it takes only the chain's advisory lock and the outbox rows it marks. It may wait for a row the consumer has claimed (at most the consumer's lock timeout), and the consumer skips the rows the writer holds (`SKIP LOCKED`).

## Read access to sensitive data

Reads are audited, but they are not actions, so they never reach the activity feed: `vibesoar_audit.reads.read_event()` builds an outbox row with `activity_processed_at` already set. API modules use the wrappers in `vibesoar_api.audit`:

```python
from vibesoar_api.audit import SensitiveResource, record_read, record_ticket_read

# Audits only tickets classified `cid`:
record_ticket_read(session, principal, ticket.id, ticket.classification, request=request)
record_read(session, principal, SensitiveResource.ACCESS_SESSION, str(s.id), request=request)
record_read(session, principal, SensitiveResource.SECRET_REF, ref.id, request=request)
```

`SensitiveResource.ENTITY` is for unmasked reads of a restricted attribute envelope such as `uebaHr` (`entity.read`, details `{"attribute", "needToKnow"}`); `vibesoar_api.entities` writes it. `SensitiveResource.SIGNAL` (`signal.read`, details `{"classification", "sourceId", "ticketId"}`) is for reads of `cid` signals and `confidential` signals of sensitive sources (DLP gateway); `vibesoar_api.signals` writes it.

The helpers are async and commit the session, so the audit record is durable before the data leaves (call them before `return`). `commit=False` batches several reads; the caller then commits before returning. The action is `<resource>.read`. Never pass the data that was read, secrets or CID values in `details`.

## CLI

```sh
uv run vs-audit append                                  # chain every pending outbox event
uv run vs-audit checkpoint --file /var/lib/vibesoar/audit-checkpoints.jsonl
uv run vs-audit verify                                  # exit 0 intact, 1 broken, 2 error
uv run vs-audit verify --anchor 1200:<hash from the SIEM>
uv run vs-audit export --format jsonl --target audit.jsonl --from-seq 1000
uv run vs-audit export --format syslog --target tls://siem.example:6514
uv run vs-audit export --target reads.jsonl --kind read --since 2026-11-01T00:00:00Z --until 2026-12-01T00:00:00Z
uv run vs-audit verify-export reads.jsonl               # offline: no database, not audited
uv run vs-audit verify-export reads.jsonl --database    # also against the chain, audited
```

Exit code 2 covers usage, configuration, connection, authentication and file errors, with a one-line message and no traceback. `verify`, `export`, `checkpoint` and `verify-export --database` write their own audit record (`audit_log.verified|exported|checkpointed|export_verified` by `os:<login>`, as `audit_append`); `export` and `checkpoint` write it before any data leaves.

## Filtered exports and their check (AN-068)

A reviewer lists every sensitive read of a period without exporting everything:

- **The filter** (`vs-audit export` and `GET /api/v1/audit/export`): `--kind read` (`kind=read`), `--action`, `--resource`, `--resource-prefix`, `--since` (inclusive) and `--until` (exclusive), RFC 3339 times with their offset. `read` is every sensitive read: an action ending in `read` after `.` or `_` (`ticket.read`, `insider.file_read`, `ticket.breach_assessment_read`, the convention of `e2e/src/readGuard.ts`) and the audit log's and the breach register's own reads (`audit_log.searched|exported|verified|export_verified`, `breach_register.exported`). The same filter runs as SQL and in Python (`vibesoar_audit.filters`), and the two agree. A filter only narrows: every record keeps its stored hash and `prevHash`.
- **The export's own record** (`audit_log.exported`) names the filter in `details.filter` (the API's in `details.payload.filter`), also when nothing matches.
- **The trailer.** A filtered CLI export fixes its range when it starts (`fromSeq` to the last record at or before `--to-seq`, else the head) and ends with a checkpoint of that range's end and a manifest line `{"kind":"export_manifest","chainId","filter","fromSeq","throughSeq","throughHash","count","digest","at","mac"}`. `digest` is the SHA-256 of `"<seq>:<hash>\n"` of every exported record in order; `mac` is HMAC-SHA256 of the canonical JSON of the other fields under the checkpoint key (no new key). A filter that matches nothing still writes a manifest, with count 0. `--no-checkpoint` is refused with a filter. An unfiltered export stays a contiguous run ending in a checkpoint of its last record.
- **`vs-audit verify-export FILE`** (JSON lines or syslog) checks, without any database: every record hashed again from its body, seq order, `prevHash` wherever two records are adjacent in the chain (and the genesis at seq 1), the checkpoint and manifest signatures and chain id, the manifest's count and digest, and that every record lies in the signed range and matches the signed filter. A file without a manifest must be a contiguous run whose last record a signed checkpoint covers. A file with neither (an API page, `--no-checkpoint`) is `UNVERIFIED` (exit 1). This offline check writes no audit record and says so.
- **`--database`** adds the full chain verification (with `--checkpoints` and `--anchor` as for `verify`), compares every exported record and the manifest's `throughHash` with the database, and runs the filter again over the signed range: a record left out (even by someone holding the key) or a record that no longer matches is reported. It writes `audit_log.export_verified` with the file's SHA-256, the record count and the filter. An API page is proven this way.
- Exit codes: 0 `OK`, 1 `BROKEN` or `UNVERIFIED`, 2 usage, key, file or database errors. The key never appears in a file, a record or a message.

Targets: `-` (stdout), a file path (created with mode 0600), `udp://host:port` (RFC 5426), `tcp://host:port` (octet counting, RFC 6587) and `tls://host:port` (RFC 5425, NFR-09). Plaintext `udp` and `tcp` are refused for anything but loopback unless `--insecure` is given. JSON lines are the canonical body plus `hash`, so an export can be re-verified without the database. Syslog messages use facility 13 (log audit), severity informational for successes and warning otherwise, structured data `[vibesoar@32473 seq=… actor=… action=… resource=… outcome=… sourceIp=… prevHash=… hash=…]` and the JSON line as message.

| Variable | Default | Meaning |
|---|---|---|
| `VIBESOAR_DATABASE_URL` | see `.env` | database; `--database-url` overrides it (avoid: shows up in process lists) |
| `VIBESOAR_AUDIT_CHAIN_ID` | `vibesoar-dev` | deployment chain id, bound into the genesis hash |
| `VIBESOAR_AUDIT_CHECKPOINT_FILE` | unset | signed checkpoint file outside the database |
| `VIBESOAR_AUDIT_CHECKPOINT_KEY_REF` | `audit/checkpoint-hmac-key` | secrets provider reference of the HMAC key |
| `VIBESOAR_AUDIT_SECRETS_FILE` | `secrets/dev-secrets.json` | development secrets provider file |
| `VIBESOAR_AUDIT_DB_ROLE` | `audit_append` | role the writer switches to; empty keeps the login role |
| `VIBESOAR_AUDIT_BATCH_SIZE` | `500` | events per writer batch |
| `VIBESOAR_AUDIT_EXPORT_FORMAT` | `jsonl` | `jsonl` or `syslog` |
| `VIBESOAR_AUDIT_EXPORT_TARGET` | `-` | export target |
| `VIBESOAR_AUDIT_SYSLOG_HOSTNAME` | host name | syslog HOSTNAME |
| `VIBESOAR_AUDIT_TLS_CA_FILE` | system store | CA bundle for `tls://` |

## API (auditor only)

| Route | Purpose |
|---|---|
| `GET /api/v1/audit/records` | search, newest first: `actorId`, `action`, `resource`, `resourcePrefix`, `outcome`, `since`, `until`, `cursor`, `limit` |
| `GET /api/v1/audit/export` | `format=jsonl\|syslog`, `fromSeq`, `toSeq`, `limit` (max 10 000 records and 8 MiB), and the filter `kind=read`, `action`, `resource`, `resourcePrefix`, `since`, `until` (AN-068); `X-Audit-Next-Seq` names the next page (the next matching seq). A page carries no signature (the API holds no checkpoint key): prove it with `vs-audit verify-export --database` |
| `GET /api/v1/audit/verify` | the chain check as JSON, in chunks of 2000 with hashing in worker threads; checkpoints are checked by the CLI |

Only the `auditor` role may call them (the check is local until VS-011). Every call, allowed or denied, is audited as `audit_log.searched|exported|verified`, committed before the response is returned. There is no mutating route, and the database rejects `UPDATE`, `DELETE` and `TRUNCATE` on `audit_log` for every role.
