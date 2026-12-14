/**
 * The envelope the dispatcher passes as the invocation payload (see spec section 5). It carries
 * the untrusted user input and the per-task credentials from the credential vending machine.
 * Nothing in this file may log or echo the credentials.
 */

export const TASK_TYPE = "screenshot";

export interface Credentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken: string;
}

export interface ScreenshotInput {
  url: string;
  width: number;
  height: number;
  fullPage: boolean;
  waitUntil: "load" | "domcontentloaded" | "networkidle2";
  delayMs: number;
}

export const SCHEMA_VERSION = 1;

export interface PresignedPut {
  url: string;
}

export interface PresignedPost {
  url: string;
  fields: Record<string, string>;
}

/**
 * `scoped`: write with the vended credentials (the schema carries `bucket` and `prefix`).
 * `presigned`: write only through these targets; the schema carries no bucket or prefix, so the
 * tenant checks that every target names exactly the keys under `outputs/<task_type>/<task_id>/`.
 */
export type OutputTarget =
  | { kind: "scoped"; bucket: string; prefix: string }
  | {
      kind: "presigned";
      claim: PresignedPut;
      screenshot: PresignedPost;
      status: PresignedPost;
    };

/** The envelope's `input` member as the schema defines it. The payload is decoded after the claim. */
export type InputRef = { kind: "inline"; data: Uint8Array } | { kind: "s3" };
export interface Envelope {
  taskId: string;
  input: InputRef;
  /** Present only when the control plane issued vended credentials. */
  credentials?: Credentials;
  output: OutputTarget;
}

export class EnvelopeError extends Error {
  constructor(message: string) {
    super(message); // messages are fixed strings; never include values from the payload
    this.name = "EnvelopeError";
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function str(value: unknown, what: string, max: number): string {
  if (typeof value !== "string" || value.length === 0 || value.length > max) {
    throw new EnvelopeError(`invalid ${what}`);
  }
  return value;
}

function intInRange(value: unknown, what: string, min: number, max: number, fallback: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw new EnvelopeError(`invalid ${what}`);
  }
  return value;
}

const S3_HOST = /^(?:[a-z0-9.-]+\.)?s3[a-z0-9.-]*\.amazonaws\.com(?:\.cn)?$/;

/**
 * Checks a presigned URL before the tenant sends anything to it: https, no userinfo, default port,
 * an S3 host, and a path that names exactly the expected key (PUT) or the bucket root (POST). The
 * envelope has no bucket field for presigned output, so the bucket is whatever the host or the
 * first path segment names. Errors carry fixed messages only; the URL is a bearer secret.
 */
function checkPresignedUrl(value: unknown, what: string, key: string | null): URL {
  const raw = str(value, what, 4096);
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new EnvelopeError(`invalid ${what}`);
  }
  if (
    url.protocol !== "https:" ||
    url.username !== "" ||
    url.password !== "" ||
    url.port !== "" ||
    url.hash !== "" ||
    !S3_HOST.test(url.hostname)
  ) {
    throw new EnvelopeError(`invalid ${what}`);
  }
  // Path-style hosts are `s3[.-]...`; anything else is `<bucket>.s3...` (virtual-hosted).
  const pathStyle = /^s3[.-]/.test(url.hostname);
  let path = url.pathname;
  if (pathStyle) {
    const m = /^\/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9](\/.*)?$/.exec(path);
    if (!m) throw new EnvelopeError(`invalid ${what}`);
    path = m[1] ?? "/";
  }
  const ok = key === null ? path === "/" : path === `/${key}`;
  if (!ok) throw new EnvelopeError(`invalid ${what}`);
  return url;
}
function parsePresignedPut(value: unknown, what: string, key: string): PresignedPut {
  if (!isRecord(value)) throw new EnvelopeError(`invalid ${what}`);
  const url = checkPresignedUrl(value.url, what, key);
  // The claim is only create-if-absent if the signature covers If-None-Match (R-OUT-09).
  const signed = (url.searchParams.get("X-Amz-SignedHeaders") ?? "").toLowerCase().split(";");
  if (!signed.includes("if-none-match")) throw new EnvelopeError(`invalid ${what}`);
  return { url: url.toString() };
}

function parsePresignedPost(value: unknown, what: string, key: string): PresignedPost {
  if (!isRecord(value)) throw new EnvelopeError(`invalid ${what}`);
  const url = checkPresignedUrl(value.url, what, null);
  const rawFields = value.fields;
  if (!isRecord(rawFields)) throw new EnvelopeError(`invalid ${what}`);
  const entries = Object.entries(rawFields);
  if (entries.length === 0 || entries.length > 32) throw new EnvelopeError(`invalid ${what}`);
  const fields: Record<string, string> = {};
  for (const [name, v] of entries) {
    if (name.length === 0 || name.length > 128 || name.toLowerCase() === "file") {
      throw new EnvelopeError(`invalid ${what}`);
    }
    fields[name] = str(v, what, 8192);
  }
  if (fields.key !== key) throw new EnvelopeError(`invalid ${what}`);
  return { url: url.toString(), fields };
}

/**
 * Validates the whole envelope without side effects (R-FN-01). Every output target must lie under
 * `outputs/<task_type>/<task_id>/` in the declared bucket.
 */
export function parseEnvelope(raw: unknown): Envelope {
  if (!isRecord(raw)) throw new EnvelopeError("invalid envelope");

  if (raw.schema_version !== SCHEMA_VERSION) {
    throw new EnvelopeError("invalid schema_version");
  }
  const taskId = str(raw.task_id, "task_id", 36);
  if (!UUID.test(taskId)) throw new EnvelopeError("invalid task_id");
  if (raw.task_type !== TASK_TYPE) throw new EnvelopeError("invalid task_type");

  let credentials: Credentials | undefined;
  if (raw.credentials !== undefined) {
    const creds = raw.credentials;
    if (!isRecord(creds)) throw new EnvelopeError("invalid credentials");
    credentials = {
      accessKeyId: str(creds.access_key_id, "credentials", 128),
      secretAccessKey: str(creds.secret_access_key, "credentials", 256),
      sessionToken: str(creds.session_token, "credentials", 8192),
    };
  }

  const out = raw.output;
  if (!isRecord(out)) throw new EnvelopeError("invalid output");
  // The prefix is fixed by the control plane. Anything else means a bug or tampering: refuse.
  const expectedPrefix = `outputs/${TASK_TYPE}/${taskId}/`;
  let output: OutputTarget;
  if (out.kind === "scoped") {
    const bucket = str(out.bucket, "output.bucket", 63);
    if (!BUCKET.test(bucket)) throw new EnvelopeError("invalid output.bucket");
    const prefix = str(out.prefix, "output.prefix", 256);
    if (prefix !== expectedPrefix) throw new EnvelopeError("invalid output.prefix");
    // Scoped output needs the vended credentials; there is nothing else to write with.
    if (credentials === undefined) throw new EnvelopeError("invalid credentials");
    output = { kind: "scoped", bucket, prefix };
  } else if (out.kind === "presigned") {
    const claim = parsePresignedPut(out.claim, "output.claim", `${expectedPrefix}_started`);
    const objects: unknown[] = Array.isArray(out.objects) ? out.objects : [];
    if (objects.length !== 2) throw new EnvelopeError("invalid output.objects");
    const screenshotKey = `${expectedPrefix}screenshot.png`;
    const statusKey = `${expectedPrefix}_status.json`;
    const keyOf = (o: unknown): unknown => (isRecord(o) && isRecord(o.fields) ? o.fields.key : undefined);
    const find = (key: string) => objects.filter((o) => keyOf(o) === key);
    const shot = find(screenshotKey);
    const stat = find(statusKey);
    if (shot.length !== 1 || stat.length !== 1) throw new EnvelopeError("invalid output.objects");
    output = {
      kind: "presigned",
      claim,
      screenshot: parsePresignedPost(shot[0], "output.objects", screenshotKey),
      status: parsePresignedPost(stat[0], "output.objects", statusKey),
    };
  } else {
    // `none` leaves the tenant nowhere to write its marker.
    throw new EnvelopeError("invalid output");
  }
  const inp = raw.input;
  if (!isRecord(inp)) throw new EnvelopeError("invalid input");
  let input: InputRef;
  if (inp.kind === "inline") {
    if (typeof inp.data_b64 !== "string" || !BASE64.test(inp.data_b64)) {
      throw new EnvelopeError("invalid input");
    }
    input = { kind: "inline", data: Buffer.from(inp.data_b64, "base64") };
  } else if (inp.kind === "s3") {
    input = { kind: "s3" }; // the screenshot task type uses inline input; rejected after the claim
  } else {
    throw new EnvelopeError("invalid input");
  }
  return { taskId, credentials, output, input };
}
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
/** The task input could not be used. Carries a fixed message only (the payload is untrusted). */
export class InputError extends Error {
  constructor() {
    super("invalid input");
    this.name = "InputError";
  }
}
/**
 * Decodes the screenshot request (UTF-8 JSON object) from the inline input bytes. Runs after the
 * claim, so a bad request is reported through the marker as INVALID_INPUT (R-FN-08).
 */
export function parseScreenshotInput(input: InputRef): ScreenshotInput {
  if (input.kind !== "inline") throw new InputError();
  let inp: unknown;
  try {
    inp = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(input.data));
  } catch {
    throw new InputError();
  }
  if (!isRecord(inp)) throw new InputError();
  try {
    const url = str(inp.url, "input.url", 2048);
    const waitUntil = inp.wait_until ?? "load";
    if (waitUntil !== "load" && waitUntil !== "domcontentloaded" && waitUntil !== "networkidle2") {
      throw new InputError();
    }
    if (inp.full_page !== undefined && typeof inp.full_page !== "boolean") throw new InputError();
    return {
      url,
      width: intInRange(inp.width, "input.width", 320, 3840, 1280),
      height: intInRange(inp.height, "input.height", 200, 4000, 800),
      fullPage: inp.full_page === true,
      waitUntil,
      delayMs: intInRange(inp.delay_ms, "input.delay_ms", 0, 5000, 0),
    };
  } catch {
    throw new InputError();
  }
}
