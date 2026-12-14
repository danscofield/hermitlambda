// Slow-emitting stream tenant for deployed test 13.3 (A-1). Follows the harness contract:
//  - one task per execution environment (R-TEN-05)
//  - validates the whole envelope before any side effect (R-FN-01)
//  - refuses a tenant ID that differs from the envelope's task_id (R-FN-02)
//  - claims the task with a presigned create-if-absent PUT before touching the input (R-TEN-04)
//  - writes the completion marker last, with `status` and a fixed code only (R-DSP-04)
// It writes the response stream slowly so a caller can disconnect while it is still running.
// Input (JSON): {"chunks": 1..60, "interval_ms": 0..10000}.
"use strict";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const S3_HOST = /^(?:[a-z0-9.-]+\.)?s3[a-z0-9.-]*\.amazonaws\.com$/;
const TASK_TYPE = "streamtest";
let used = false;

function isRecord(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function s3Url(value, key) {
  if (typeof value !== "string" || value.length > 4096) throw new Error("bad url");
  const u = new URL(value);
  if (u.protocol !== "https:" || u.username || u.password || u.port || !S3_HOST.test(u.hostname)) {
    throw new Error("bad url");
  }
  if (key !== null && decodeURIComponent(u.pathname) !== `/${key}`) throw new Error("bad url");
  return u.toString();
}

function parseEnvelope(raw) {
  if (!isRecord(raw) || raw.schema_version !== 1) throw new Error("bad envelope");
  if (typeof raw.task_id !== "string" || !UUID.test(raw.task_id)) throw new Error("bad envelope");
  if (raw.task_type !== TASK_TYPE) throw new Error("bad envelope");
  if (raw.credentials !== undefined) throw new Error("bad envelope");
  const out = raw.output;
  if (!isRecord(out) || out.kind !== "presigned") throw new Error("bad envelope");
  const prefix = `outputs/${TASK_TYPE}/${raw.task_id}/`;
  if (!isRecord(out.claim)) throw new Error("bad envelope");
  const claim = s3Url(out.claim.url, `${prefix}_started`);
  if (!(new URL(claim).searchParams.get("X-Amz-SignedHeaders") || "").toLowerCase().split(";").includes("if-none-match")) {
    throw new Error("bad envelope");
  }
  if (!Array.isArray(out.objects) || out.objects.length !== 1) throw new Error("bad envelope");
  const obj = out.objects[0];
  if (!isRecord(obj) || !isRecord(obj.fields) || obj.fields.key !== `${prefix}_status.json`) {
    throw new Error("bad envelope");
  }
  const fields = {};
  for (const [k, v] of Object.entries(obj.fields)) {
    if (typeof v !== "string" || k.toLowerCase() === "file") throw new Error("bad envelope");
    fields[k] = v;
  }
  const inp = raw.input;
  if (!isRecord(inp) || inp.kind !== "inline" || typeof inp.data_b64 !== "string") throw new Error("bad envelope");
  return { taskId: raw.task_id, claim, status: { url: s3Url(obj.url, null), fields }, input: Buffer.from(inp.data_b64, "base64") };
}

async function claim(url) {
  const r = await fetch(url, { method: "PUT", headers: { "If-None-Match": "*" }, body: "", redirect: "error", signal: AbortSignal.timeout(20000) });
  if (r.status >= 200 && r.status < 300) return true;
  if (r.status === 412 || r.status === 409) return false;
  throw new Error(`status ${r.status}`);
}

async function putMarker(target, marker) {
  const form = new FormData();
  for (const [k, v] of Object.entries(target.fields)) form.append(k, v);
  form.append("file", new Blob([JSON.stringify(marker)], { type: "application/json" }), "upload");
  const r = await fetch(target.url, { method: "POST", body: form, redirect: "error", signal: AbortSignal.timeout(20000) });
  if (r.status < 200 || r.status >= 300) throw new Error("marker failed");
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

exports.handler = awslambda.streamifyResponse(async (event, responseStream, context) => {
  // Plain InvokeWithResponseStream: raw bytes, no HTTP-integration prelude (that is for function URLs).
  const stream = responseStream;
  // A caller that disconnected must not crash the invocation: keep running to the marker.
  stream.on("error", () => {});
  const end = (text) => { try { if (text) stream.write(text); stream.end(); } catch { /* disconnected */ } };
  const write = (text) => { try { stream.write(text); } catch { /* disconnected */ } };
  if (used) return end("ALREADY_USED\n");
  used = true;
  let env;
  try {
    env = parseEnvelope(event);
  } catch {
    return end("INVALID_ENVELOPE\n");
  }
  const tenantId = context.tenantId ?? context.tenant_id;
  if (tenantId !== env.taskId) return end("TENANT_MISMATCH\n");
  try {
    if (!(await claim(env.claim))) return end("DUPLICATE\n");
  } catch (e) {
    // Diagnosis without logs (the role is ENI-only): an HTTP status or an error class name, never a URL.
    const why = /^status \d{3}$/.test(e && e.message) ? e.message : (e && e.name) || "error";
    const cause = e && e.cause && (e.cause.code || e.cause.name);
    return end(`INTERNAL claim ${why}${typeof cause === "string" && /^[A-Za-z_]{1,40}$/.test(cause) ? " " + cause : ""}\n`);
  }
  let code = "OK";
  const startedAt = Date.now();
  try {
    const input = JSON.parse(env.input.toString("utf8"));
    const chunks = input.chunks, interval = input.interval_ms;
    if (!Number.isInteger(chunks) || chunks < 1 || chunks > 60) throw new Error("input");
    if (!Number.isInteger(interval) || interval < 0 || interval > 10000) throw new Error("input");
    for (let i = 1; i <= chunks; i++) {
      write(`chunk ${String(i).padStart(2, "0")}/${chunks}\n`);
      if (i < chunks) await sleep(interval);
    }
  } catch (e) {
    code = e instanceof SyntaxError || (e && e.message === "input") ? "INVALID_INPUT" : "INTERNAL";
  }
  // Marker last. A write failure after the stream ended is left to the sweeper.
  try {
    await putMarker(env.status, code === "OK" ? { status: "ok" } : { status: "error", error_code: code });
  } catch {
    // nothing else to report to
  }
  void startedAt;
  end();
});
