import assert from "node:assert/strict";
import test from "node:test";
import { InputError, parseEnvelope, parseScreenshotInput } from "../src/envelope";
import { createHandler, type Deps } from "../src/handler";
import type { BrowserLike } from "../src/browser";
import type { OutputSink, StatusMarker } from "../src/output";

const ID = "3f1c2a4e-5b6d-4e7f-8a9b-0c1d2e3f4a5b";
const PREFIX = `outputs/screenshot/${ID}/`;
const HOST = "hermit-out.s3.us-west-2.amazonaws.com";
const b64 = (v: unknown) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64");

/** The shape envelope.schema.json defines for presigned output, as the dispatcher sends it. */
function presignedEnvelope(): any {
  const post = (key: string) => ({ url: `https://${HOST}/`, fields: { key, policy: "p", "x-amz-signature": "s" } });
  return {
    schema_version: 1,
    task_id: ID,
    task_type: "screenshot",
    input: { kind: "inline", data_b64: b64({ url: "https://example.com/" }) },
    output: {
      kind: "presigned",
      claim: {
        url: `https://${HOST}/${PREFIX}_started?X-Amz-SignedHeaders=host%3Bif-none-match&X-Amz-Signature=x`,
        headers: { "If-None-Match": "*" },
      },
      objects: [post(`${PREFIX}screenshot.png`), post(`${PREFIX}_status.json`)],
    },
  };
}

test("presigned envelope per the schema is accepted and the input is decoded from data_b64", () => {
  const env = parseEnvelope(presignedEnvelope());
  assert.equal(env.output.kind, "presigned");
  assert.deepEqual(parseScreenshotInput(env.input), {
    url: "https://example.com/", width: 1280, height: 800, fullPage: false, waitUntil: "load", delayMs: 0,
  });
});

test("presigned output with a bucket or prefix key is not required and a wrong key is refused", () => {
  const e = presignedEnvelope();
  e.output.objects[0].fields.key = `outputs/screenshot/other/screenshot.png`;
  assert.throws(() => parseEnvelope(e));
  const f = presignedEnvelope();
  f.output.claim.url = f.output.claim.url.replace("_started", "_other");
  assert.throws(() => parseEnvelope(f));
  const g = presignedEnvelope();
  g.output.objects[1].url = "https://evil.example.com/";
  assert.throws(() => parseEnvelope(g));
});

test("input not in schema form is refused; bad payloads surface as InputError, not INVALID_ENVELOPE", () => {
  const e = presignedEnvelope();
  e.input = { url: "https://example.com/" }; // the pre-fix shape
  assert.throws(() => parseEnvelope(e));
  for (const bad of ["not json", "[]", { url: 5 }, { url: "https://a.b/", width: 1 }]) {
    const env = presignedEnvelope();
    env.input.data_b64 = b64(bad);
    assert.throws(() => parseScreenshotInput(parseEnvelope(env).input), InputError);
  }
});

test("handler writes INVALID_INPUT to the marker for an undecodable payload, after the claim", async () => {
  const calls: string[] = [];
  const markers: StatusMarker[] = [];
  const out: OutputSink = {
    claim: async () => (calls.push("claim"), true),
    putScreenshot: async () => void calls.push("shot"),
    putStatus: async (m) => (calls.push("status"), void markers.push(m)),
  };
  const browser: BrowserLike = { screenshot: async () => new Uint8Array(), close: async () => {} };
  const deps: Deps = { createOutput: () => out, launchBrowser: async () => browser, reserveMs: 1, tenantIdFrom: () => ID };
  const env = presignedEnvelope();
  env.input.data_b64 = b64("not json");
  const r = await createHandler(deps)(env, { getRemainingTimeInMillis: () => 60000 } as never);
  assert.equal(r.code, "INVALID_INPUT");
  assert.deepEqual(calls, ["claim", "status"]);
  assert.deepEqual(markers, [{ status: "error", error_code: "INVALID_INPUT" }]);
});
