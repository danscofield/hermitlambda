# Tenant harness conformance check (R-NFR-08, R-NFR-10)

A harness in any language proves it meets the tenant contract (R-FN-01 to R-FN-08) by running:

```sh
node conformance/run.mjs [--task-type T] [--input-json J] [--extension-codes A,B] -- <driver command>
```

Requires Node 18+; no packages. Exit code is 0 when every check passes. The runner builds its
fixtures from `crates/core/schemas/v1` and checks that each invalid fixture really violates the
schema and each marker the harness writes satisfies `marker.schema.json`.

TypeScript reference: `scripts/conformance.sh` (also run in CI by `.github/workflows/conformance.yml`).

## Driver protocol

The driver is a small program you write around your handler. The runner starts it once per case, with
the case as JSON on stdin, and reads one JSON line from stdout. The runner sets `AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` to canary values; a harness that signs with them fails.

Input:

| Field | Meaning |
|-------|---------|
| `envelope` | The invocation payload (schema-valid or deliberately invalid). Scoped output, inline input (`data_b64` is base64 JSON). Adapt it to your task parser if needed. |
| `context.tenant_id` | Tenant ID from the invocation context; `null` means absent. |
| `s3_claim` | `win`: the `_started` conditional write succeeds. `lose`: it fails with 412. |
| `fault` | `null`, `timeout`, `output_too_large`, `unexpected` (throws an error whose message is `fault_message`), `invalid_input` (the task input is unusable). |

The driver runs the real handler once, with a fake S3 that records requests, and answers:

```json
{ "result": { "code": "OK" },
  "requests": [ { "method": "PUT", "bucket": "b", "key": "outputs/t/<id>/_started",
                  "if_none_match": true, "access_key_id": "AKIA...", "session_token": "...",
                  "body_b64": "..." } ] }
```

`access_key_id` is the key in the request's SigV4 `Credential=` field. `result.code` is one of
`OK`, `INVALID_ENVELOPE`, `TENANT_MISMATCH`, `DUPLICATE`, or the error code written to the marker.
The TypeScript driver (`harnesses/typescript/driver.ts`) points the real AWS SDK client at a local
HTTP server; any approach that records the real outgoing calls works.

## What is checked

| Area | Checks |
|------|--------|
| Envelope validation | Each missing required field, bad UUID v4, wrong `schema_version`, bad `task_type`, wrong shapes: result `INVALID_ENVELOPE` and zero S3 requests. A valid envelope is accepted. |
| Tenant ID | Different, absent, empty and case-altered IDs give `TENANT_MISMATCH` with zero requests; an exact match proceeds. |
| S3 claim | First write is `<prefix>_started` with `If-None-Match: *`. A lost claim gives `DUPLICATE` with no other write and no marker. |
| Explicit credentials | Every request is signed with the envelope's key and token, never the ambient ones. |
| Marker ordering | Claim first, `_status.json` exactly once and last, result object before it, marker valid against the schema, status matches the outcome. |
| Error codes | `timeout`, `output_too_large`, `unexpected` map to `TIMEOUT`, `OUTPUT_TOO_LARGE`, `INTERNAL`; `invalid_input` maps to `INVALID_INPUT` or a documented extension (`--extension-codes`); no failure text reaches the marker. |
