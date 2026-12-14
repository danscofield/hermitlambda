/**
 * Conformance driver for the TypeScript reference harness (examples/screenshot-tenant/tenant).
 * Reads one case from stdin, runs the real handler once against a local fake S3 endpoint, and
 * prints {result, requests} as one JSON line. The real S3 client, writer and handler are used; only
 * the browser is faked. Protocol: conformance/README.md.
 */
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { OutputTooLargeError, type BrowserLike } from "../../../examples/screenshot-tenant/tenant/src/browser";
import { createHandler, defaultDeps } from "../../../examples/screenshot-tenant/tenant/src/handler";

interface Case {
  envelope: any;
  context: { tenant_id: string | null };
  s3_claim: "win" | "lose";
  fault: null | "timeout" | "output_too_large" | "unexpected" | "invalid_input";
  fault_message?: string;
  leak_marker?: string;
}

interface Recorded {
  method: string;
  bucket: string;
  key: string;
  if_none_match: boolean;
  access_key_id: string;
  session_token: string;
  body_b64: string;
}

async function readAll(stream: NodeJS.ReadableStream): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const c of stream) chunks.push(Buffer.from(c as Buffer));
  return Buffer.concat(chunks);
}

async function main(): Promise<void> {
  const c = JSON.parse((await readAll(process.stdin)).toString("utf8")) as Case;
  const requests: Recorded[] = [];

  const server = createServer(async (req, res) => {
    const body = await readAll(req);
    const [, bucket = "", ...rest] = (req.url ?? "").split("?")[0]!.split("/");
    const auth = String(req.headers.authorization ?? "");
    requests.push({
      method: req.method ?? "",
      bucket,
      key: decodeURIComponent(rest.join("/")),
      if_none_match: req.headers["if-none-match"] === "*",
      access_key_id: /Credential=([^/]+)\//.exec(auth)?.[1] ?? "",
      session_token: String(req.headers["x-amz-security-token"] ?? ""),
      body_b64: body.toString("base64"),
    });
    const isClaim = (req.url ?? "").split("?")[0]!.endsWith("/_started");
    res.statusCode = isClaim && c.s3_claim === "lose" ? 412 : 200;
    res.setHeader("content-type", "application/xml");
    res.end(res.statusCode === 412 ? "<Error><Code>PreconditionFailed</Code></Error>" : "");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as AddressInfo).port;
  process.env.AWS_ENDPOINT_URL_S3 = `http://127.0.0.1:${port}`;
  process.env.AWS_REQUEST_CHECKSUM_CALCULATION = "WHEN_REQUIRED";
  process.env.AWS_RESPONSE_CHECKSUM_VALIDATION = "WHEN_REQUIRED";
  process.env.AWS_REGION = "us-east-1";

  const message = c.fault_message ?? "failure";
  const browser: BrowserLike = {
    async screenshot() {
      switch (c.fault) {
        case "timeout": { const e = new Error(message); e.name = "TimeoutError"; throw e; }
        case "output_too_large": throw new OutputTooLargeError();
        case "unexpected": throw new Error(message);
        default: return new Uint8Array([0x89, 0x50, 0x4e, 0x47]);
      }
    },
    async close() {},
  };
  const handler = createHandler({ ...defaultDeps, launchBrowser: async () => browser, reserveMs: 1000 });

  // The envelope goes to the handler exactly as the dispatcher would send it. For the
  // invalid_input fault the inline payload is replaced by one that is not a JSON object.
  const event = structuredClone(c.envelope);
  if (c.fault === "invalid_input" && event?.input?.kind === "inline") {
    event.input.data_b64 = Buffer.from("not json", "utf8").toString("base64");
  }
  const context = {
    tenantId: c.context.tenant_id ?? undefined,
    getRemainingTimeInMillis: () => 300_000,
  } as never;

  const result = await handler(event, context);
  server.close();
  process.stdout.write(JSON.stringify({ result: { code: result.code }, requests }) + "\n");
  process.exit(0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
