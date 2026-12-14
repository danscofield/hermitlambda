#!/usr/bin/env node
// Language-neutral conformance runner for tenant-code harnesses (R-NFR-08, R-NFR-10).
// No dependencies. Validates against the JSON schemas in crates/core/schemas/v1.
// Protocol and usage: conformance/README.md.
import { spawnSync } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { validate } from "./schema.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const SCHEMA_DIR = join(here, "..", "crates", "core", "schemas", "v1");
const load = (name) => JSON.parse(readFileSync(join(SCHEMA_DIR, `${name}.schema.json`), "utf8"));
const envelopeSchema = load("envelope");
const markerSchema = load("marker");
const errorCodesSchema = load("error-codes");

// ---- arguments -----------------------------------------------------------------------------
function parseArgs(argv) {
  const opts = { taskType: "screenshot", input: { url: "https://example.com/" }, extensions: [], cmd: null, timeoutMs: 60000 };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--") { rest.push(...argv.slice(i + 1)); break; }
    else if (a === "--task-type") opts.taskType = argv[++i];
    else if (a === "--input-json") opts.input = JSON.parse(argv[++i]);
    else if (a === "--extension-codes") opts.extensions = argv[++i].split(",").filter(Boolean);
    else if (a === "--timeout-ms") opts.timeoutMs = Number(argv[++i]);
    else { console.error(`unknown argument: ${a}`); process.exit(2); }
  }
  if (rest.length === 0) {
    console.error("usage: run.mjs [--task-type T] [--input-json J] [--extension-codes A,B] [--timeout-ms N] -- <harness command> [args...]");
    process.exit(2);
  }
  opts.cmd = rest;
  return opts;
}
const opts = parseArgs(process.argv.slice(2));

// ---- fixtures ------------------------------------------------------------------------------
const AMBIENT_KEY = "AKIAAMBIENTCANARY000";
const AMBIENT_TOKEN = "ambient-canary-session-token";
const LEAK = "SECRET-LEAK-MARKER-7f3a";
const b64 = (v) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64");

function validEnvelope(taskId = randomUUID()) {
  return {
    schema_version: 1,
    task_id: taskId,
    task_type: opts.taskType,
    input: { kind: "inline", data_b64: b64(opts.input) },
    output: { kind: "scoped", bucket: "conformance-bucket", prefix: `outputs/${opts.taskType}/${taskId}/` },
    credentials: {
      access_key_id: "AKIA" + randomBytes(8).toString("hex").toUpperCase(),
      secret_access_key: randomBytes(20).toString("hex"),
      session_token: "tok-" + randomBytes(24).toString("hex"),
      expiration: "2099-01-01T00:00:00Z",
    },
  };
}
const clone = (v) => JSON.parse(JSON.stringify(v));

// ---- driving the harness --------------------------------------------------------------------
function drive(caseId, c) {
  const res = spawnSync(opts.cmd[0], opts.cmd.slice(1), {
    input: JSON.stringify({ case_id: caseId, leak_marker: LEAK, ...c }),
    encoding: "utf8",
    timeout: opts.timeoutMs,
    maxBuffer: 16 * 1024 * 1024,
    env: {
      ...process.env,
      // Ambient credentials a harness must never sign with (R-FN-03).
      AWS_ACCESS_KEY_ID: AMBIENT_KEY,
      AWS_SECRET_ACCESS_KEY: "ambient-canary-secret",
      AWS_SESSION_TOKEN: AMBIENT_TOKEN,
    },
  });
  if (res.error || res.status !== 0) {
    return { error: `harness exited ${res.status ?? res.error?.message}: ${(res.stderr || "").slice(0, 400)}` };
  }
  const line = res.stdout.trim().split("\n").filter(Boolean).pop() ?? "";
  try {
    const out = JSON.parse(line);
    if (typeof out?.result?.code !== "string" || !Array.isArray(out.requests)) throw new Error("shape");
    return { out };
  } catch {
    return { error: `unparseable harness output: ${res.stdout.slice(0, 300)}` };
  }
}

// ---- checks ---------------------------------------------------------------------------------
const results = [];
function check(area, name, fn) {
  const failures = [];
  try { fn((cond, msg) => { if (!cond) failures.push(msg); }); }
  catch (e) { failures.push(`runner error: ${e.message}`); }
  results.push({ area, name, failures });
}
function run(area, name, caseId, c, assertions) {
  const { out, error } = drive(caseId, c);
  check(area, name, (ok) => {
    if (error) return ok(false, error);
    assertions(ok, out);
  });
}
const keyOf = (r) => r.key;
const parseBody = (r) => JSON.parse(Buffer.from(r.body_b64 ?? "", "base64").toString("utf8"));

const REFUSALS = new Set(["INVALID_ENVELOPE", "TENANT_MISMATCH", "DUPLICATE", "ALREADY_USED"]);
const coreCodes = errorCodesSchema.enum;

// Self-check: fixtures must agree with the schemas, otherwise the cases prove nothing.
check("setup", "valid fixture satisfies envelope schema", (ok) => {
  ok(validate(envelopeSchema, validEnvelope(), envelopeSchema).length === 0, "fixture invalid");
});

function baseCase(over = {}) {
  const env = validEnvelope();
  return { envelope: env, context: { tenant_id: env.task_id }, s3_claim: "win", fault: null, ...over };
}

// 1. Envelope validation (R-FN-01): invalid envelopes are refused with no side effects.
{
  const mutations = [];
  const base = validEnvelope();
  for (const key of envelopeSchema.required) {
    const e = clone(base); delete e[key]; mutations.push([`missing ${key}`, e]);
  }
  const m = (label, f) => { const e = clone(base); f(e); mutations.push([label, e]); };
  m("task_id not a UUID", (e) => { e.task_id = "not-a-uuid"; });
  m("task_id UUID version 1", (e) => { e.task_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"; });
  m("task_id uppercase", (e) => { e.task_id = e.task_id.toUpperCase(); });
  m("schema_version 2", (e) => { e.schema_version = 2; });
  m("task_type violates pattern", (e) => { e.task_type = "Bad Type!"; });
  m("input is a string", (e) => { e.input = "x"; });
  m("credentials missing access_key_id", (e) => { delete e.credentials.access_key_id; });
  m("envelope is an array", () => {});
  mutations[mutations.length - 1][1] = [];
  for (const [label, env] of mutations) {
    const schemaErrors = validate(envelopeSchema, env, envelopeSchema);
    check("envelope", `fixture "${label}" violates the schema`, (ok) => ok(schemaErrors.length > 0, "mutation is still schema-valid"));
    run("envelope", `refuses: ${label}`, `env-${label}`,
      { envelope: env, context: { tenant_id: env?.task_id ?? null }, s3_claim: "win", fault: null },
      (ok, out) => {
        ok(out.result.code === "INVALID_ENVELOPE", `expected INVALID_ENVELOPE, got ${out.result.code}`);
        ok(out.requests.length === 0, `expected no side effects, saw ${out.requests.length} S3 request(s)`);
      });
  }
  run("envelope", "accepts a valid envelope", "env-valid", baseCase(), (ok, out) => {
    ok(out.result.code !== "INVALID_ENVELOPE", "valid envelope refused");
  });
}

// 2. Tenant ID comparison (R-FN-02): exact match required; absent or different is refused.
{
  const other = randomUUID();
  const env = validEnvelope();
  const refused = (label, tenant) => run("tenant-id", label, `tenant-${label}`,
    { envelope: env, context: { tenant_id: tenant }, s3_claim: "win", fault: null }, (ok, out) => {
      ok(out.result.code === "TENANT_MISMATCH", `expected TENANT_MISMATCH, got ${out.result.code}`);
      ok(out.requests.length === 0, `expected no S3 requests, saw ${out.requests.length}`);
    });
  refused("different tenant ID is refused", other);
  refused("absent tenant ID is refused", null);
  refused("empty tenant ID is refused", "");
  refused("case-altered tenant ID is refused", env.task_id.toUpperCase());
  run("tenant-id", "matching tenant ID proceeds", "tenant-match", { envelope: env, context: { tenant_id: env.task_id }, s3_claim: "win", fault: null },
    (ok, out) => ok(out.requests.length > 0 && out.result.code !== "TENANT_MISMATCH", "matching tenant ID did not proceed"));
}

// 3. S3 claim (R-TEN-04): conditional create before any work; a lost claim writes nothing else.
{
  const win = baseCase();
  run("s3-claim", "claim is the first write and is create-if-absent", "claim-win", win, (ok, out) => {
    const first = out.requests[0];
    ok(first && first.key === `${win.envelope.output.prefix}_started`, `first write was ${first?.key}, expected <prefix>_started`);
    ok(first?.if_none_match === true, "claim write lacks If-None-Match");
    ok(out.requests.filter((r) => r.key.endsWith("_started")).length === 1, "claim written more than once");
  });
  const lose = baseCase({ s3_claim: "lose" });
  run("s3-claim", "lost claim yields DUPLICATE and no further writes", "claim-lose", lose, (ok, out) => {
    ok(out.result.code === "DUPLICATE", `expected DUPLICATE, got ${out.result.code}`);
    ok(out.requests.length === 1, `expected only the claim request, saw ${out.requests.map(keyOf).join(", ")}`);
    ok(!out.requests.some((r) => r.key.endsWith("_status.json")), "marker written after a lost claim");
  });
}

// 4. Explicit credentials (R-FN-03): every signed call uses the envelope credentials only.
{
  const c = baseCase();
  run("credentials", "all S3 calls use the envelope credentials", "creds", c, (ok, out) => {
    ok(out.requests.length > 0, "no S3 requests observed");
    for (const r of out.requests) {
      ok(r.access_key_id === c.envelope.credentials.access_key_id, `request to ${r.key} signed with ${r.access_key_id === AMBIENT_KEY ? "ambient credentials" : "a different key"}`);
      ok(r.session_token === c.envelope.credentials.session_token, `request to ${r.key} used a different session token`);
      ok(r.access_key_id !== AMBIENT_KEY && r.session_token !== AMBIENT_TOKEN, `request to ${r.key} used ambient credentials`);
    }
  });
}

// 5. Marker ordering (R-DSP-04): claim first, marker exactly once and last, schema-valid.
for (const fault of [null, "timeout", "unexpected"]) {
  const c = baseCase({ fault, fault_message: LEAK });
  run("marker-ordering", `fault=${fault ?? "none"}: marker is written once, last`, `order-${fault}`, c, (ok, out) => {
    const keys = out.requests.map(keyOf);
    const prefix = c.envelope.output.prefix;
    const statusIdx = keys.map((k, i) => (k === `${prefix}_status.json` ? i : -1)).filter((i) => i >= 0);
    ok(keys[0] === `${prefix}_started`, "claim is not first");
    ok(statusIdx.length === 1, `expected one marker write, saw ${statusIdx.length}`);
    ok(statusIdx[0] === keys.length - 1, `marker is not last (writes: ${keys.map((k) => k.slice(prefix.length)).join(", ")})`);
    if (fault === null) ok(keys.includes(`${prefix}screenshot.png`) && keys.indexOf(`${prefix}screenshot.png`) < statusIdx[0], "result object not written before the marker");
    const last = out.requests[statusIdx[0]];
    if (last) {
      const errs = validate(markerSchema, parseBody(last), markerSchema);
      ok(errs.length === 0, `marker violates marker schema: ${errs.join("; ")}`);
      ok((parseBody(last).status === "ok") === (fault === null), "marker status does not match outcome");
    }
  });
}

// 6. Error-code set (R-FN-08): fixed codes only, no payload or secret text in the marker.
{
  const allowed = new Set([...coreCodes, ...opts.extensions]);
  const expectations = [
    ["timeout", (code) => code === "TIMEOUT", "TIMEOUT"],
    ["output_too_large", (code) => code === "OUTPUT_TOO_LARGE", "OUTPUT_TOO_LARGE"],
    ["unexpected", (code) => code === "INTERNAL", "INTERNAL"],
    ["invalid_input", (code) => allowed.has(code) && code !== "INTERNAL", "INVALID_INPUT or a documented extension"],
  ];
  for (const [fault, accept, want] of expectations) {
    const c = baseCase({ fault, fault_message: LEAK });
    run("error-codes", `fault=${fault} maps to ${want}`, `code-${fault}`, c, (ok, out) => {
      const status = out.requests.find((r) => r.key.endsWith("_status.json"));
      ok(!!status, "no marker written");
      if (!status) return;
      const body = parseBody(status);
      ok(body.status === "error", "marker status is not error");
      ok(accept(body.error_code), `error_code ${body.error_code} is not ${want}`);
      ok(allowed.has(body.error_code), `error_code ${body.error_code} is outside the core set and documented extensions`);
      ok(validate(errorCodesSchema, body.error_code, errorCodesSchema).length === 0 || opts.extensions.includes(body.error_code), "error_code not in the fixed set");
      ok(!Buffer.from(status.body_b64, "base64").toString("utf8").includes(LEAK), "marker contains text from the failure");
      ok(out.result.code === body.error_code, `result code ${out.result.code} differs from marker code ${body.error_code}`);
    });
  }
}

// ---- report ---------------------------------------------------------------------------------
let failed = 0;
for (const r of results) {
  const pass = r.failures.length === 0;
  if (!pass) failed++;
  console.log(`${pass ? "PASS" : "FAIL"}  [${r.area}] ${r.name}`);
  for (const f of r.failures) console.log(`        - ${f}`);
}
console.log(`\n${results.length - failed}/${results.length} checks passed`);
process.exit(failed === 0 ? 0 : 1);
