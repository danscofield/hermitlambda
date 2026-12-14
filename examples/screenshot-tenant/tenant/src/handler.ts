import type { Context } from "aws-lambda";
import {
  OutputTooLargeError,
  launchChrome,
  parseProxyAddress,
  type BrowserLike,
} from "./browser";
import {
  EnvelopeError,
  InputError,
  parseEnvelope,
  parseScreenshotInput,
  type Envelope,
} from "./envelope";
import {
  OutputWriter,
  PresignedOutputWriter,
  createS3,
  type MarkerErrorCode,
  type OutputSink,
} from "./output";
import { UrlPolicyError, validateTargetUrl } from "./url-policy";

/**
 * Screenshot tenant. One invocation handles exactly one task (spec invariants 1, 13):
 *  - single use per execution environment, plus an S3 conditional claim across environments,
 *  - AWS clients use only the credentials from the envelope, never the execution role,
 *  - the last write is the completion marker, with fixed error codes only.
 */

export type ResultCode =
  | "OK"
  | "ALREADY_USED"
  | "INVALID_ENVELOPE"
  | "TENANT_MISMATCH"
  | "DUPLICATE"
  | "INVALID_INPUT"
  | "INVALID_URL"
  | "NAVIGATION_FAILED"
  | "TIMEOUT"
  | "OUTPUT_TOO_LARGE"
  | "INTERNAL";

export interface HandlerResult {
  ok: boolean;
  code: ResultCode;
  /**
   * Fixed-vocabulary phase that failed, for diagnosis without logs (the execution role is a
   * zero-log canary, R-CAN-01). Only visible to a synchronous invoker; never contains payload text.
   */
  stage?: "input" | "launch" | "navigate" | "upload";
}

export interface Deps {
  /** Builds the output channel. Must use only what the envelope carries, never ambient credentials. */
  createOutput(envelope: Envelope): OutputSink;
  launchBrowser(): Promise<BrowserLike>;
  /** Milliseconds reserved at the end of the invocation for uploading results and the marker. */
  reserveMs: number;
  /** Read the tenant ID from the Lambda context. */
  tenantIdFrom(context: Context): string | undefined;
}

const MIN_NAV_TIMEOUT_MS = 5_000;
const MAX_NAV_TIMEOUT_MS = 60_000;

export const defaultDeps: Deps = {
  createOutput: (envelope) => {
    const o = envelope.output;
    if (o.kind === "presigned") {
      return new PresignedOutputWriter(o.claim, o.screenshot, o.status);
    }
    // parseEnvelope guarantees credentials for scoped output.
    const credentials = envelope.credentials;
    if (!credentials) throw new Error("missing credentials");
    return new OutputWriter(
      createS3(credentials, process.env.AWS_REGION ?? "us-east-1"),
      o.bucket,
      o.prefix,
    );
  },
  launchBrowser: () => launchChrome(parseProxyAddress(process.env.EGRESS_PROXY)),
  reserveMs: 15_000,
  // Lambda exposes the tenant ID on the context object. The property name is taken from the
  // docs for tenant isolation; the Node.js context page does not list it, so it is read defensively.
  tenantIdFrom: (context) => {
    const c = context as unknown as { tenantId?: unknown; tenant_id?: unknown };
    const value = c.tenantId ?? c.tenant_id;
    return typeof value === "string" ? value : undefined;
  },
};

export function createHandler(deps: Deps) {
  let used = false; // per execution environment

  return async function handler(event: unknown, context: Context): Promise<HandlerResult> {
    if (used) return { ok: false, code: "ALREADY_USED" };
    used = true;

    let envelope: Envelope;
    try {
      envelope = parseEnvelope(event);
    } catch (err) {
      if (!(err instanceof EnvelopeError)) throw err;
      return { ok: false, code: "INVALID_ENVELOPE" };
    }

    // The tenant ID Lambda routed this invocation by must be the task ID in the envelope.
    const contextTenantId = deps.tenantIdFrom(context);
    // Absent or different: refuse (R-FN-02).
    if (contextTenantId === undefined || contextTenantId !== envelope.taskId) {
      return { ok: false, code: "TENANT_MISMATCH" };
    }

    let out: OutputSink;
    try {
      out = deps.createOutput(envelope);
      // Claim before touching the untrusted input. A failed claim writes no marker (R-TEN-04).
      if (!(await out.claim())) return { ok: false, code: "DUPLICATE" };
    } catch {
      return { ok: false, code: "INTERNAL" }; // cannot even write to our prefix; nothing to report to
    }

    let browser: BrowserLike | undefined;
    let code: "OK" | MarkerErrorCode = "OK";
    let stage: HandlerResult["stage"] = "input";
    try {
      const input = parseScreenshotInput(envelope.input);
      const url = validateTargetUrl(input.url);
      const budget = context.getRemainingTimeInMillis() - deps.reserveMs;
      const navTimeout = Math.min(MAX_NAV_TIMEOUT_MS, Math.max(MIN_NAV_TIMEOUT_MS, budget));
      stage = "launch";
      browser = await withDeadline(deps.launchBrowser(), budget);
      stage = "navigate";
      const png = await withDeadline(browser.screenshot(url, input, navTimeout), budget);
      stage = "upload";
      await out.putScreenshot(png);
    } catch (err) {
      code = classify(err);
    } finally {
      await browser?.close();
    }

    try {
      await out.putStatus(code === "OK" ? { status: "ok" } : { status: "error", error_code: code });
    } catch {
      return { ok: false, code: "INTERNAL" }; // the sweeper will finalize the task
    }
    return code === "OK" ? { ok: true, code } : { ok: false, code, stage };
  };
}

class DeadlineError extends Error {
  constructor() {
    super("deadline exceeded");
    this.name = "DeadlineError";
  }
}

function withDeadline<T>(promise: Promise<T>, ms: number): Promise<T> {
  if (ms <= 0) return Promise.reject(new DeadlineError());
  let timer: NodeJS.Timeout;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new DeadlineError()), ms);
  });
  return Promise.race([promise, deadline]).finally(() => clearTimeout(timer));
}

/**
 * Maps errors to the fixed marker code set (R-FN-08 plus INVALID_URL and NAVIGATION_FAILED from
 * R-SHOT-06). Only the error's type or name selects a code; its message is inspected for the
 * browser's `net::ERR_` prefix but never copied anywhere.
 */
export function classify(err: unknown): MarkerErrorCode {
  if (err instanceof InputError) return "INVALID_INPUT";
  if (err instanceof UrlPolicyError) return "INVALID_URL";
  if (err instanceof OutputTooLargeError) return "OUTPUT_TOO_LARGE";
  if (err instanceof DeadlineError) return "TIMEOUT";
  const e = err as { name?: unknown; message?: unknown };
  if (e?.name === "TimeoutError") return "TIMEOUT";
  if (typeof e?.message === "string" && e.message.includes("net::ERR_")) return "NAVIGATION_FAILED";
  return "INTERNAL";
}

export const handler = createHandler(defaultDeps);
