"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// infra/verify/a2/node-entry.ts
var node_entry_exports = {};
__export(node_entry_exports, {
  handler: () => handler2
});
module.exports = __toCommonJS(node_entry_exports);

// infra/verify/a2/stub.js
var stub_default = {};

// examples/screenshot-tenant/tenant/src/tls-forwarder.ts
var import_node_crypto = require("node:crypto");
var import_node_net = require("node:net");
var import_node_tls = require("node:tls");
var MAX_HEAD_BYTES = 8192;
var HOST = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
var BAD_GATEWAY = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
var BAD_REQUEST = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
function parseConnectHead(head) {
  const line = head.split("\r\n", 1)[0] ?? "";
  const m = /^CONNECT ([^\s:]+):443 HTTP\/1\.[01]$/.exec(line);
  if (!m) return null;
  const host = m[1].toLowerCase();
  if ((0, import_node_net.isIP)(host) !== 0 || !HOST.test(host)) return null;
  return host;
}
function readHead(socket, timeoutMs) {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => done(new Error("head timeout")), timeoutMs);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf("\r\n\r\n");
      if (end >= 0) return done(null, end);
      if (buf.length > MAX_HEAD_BYTES) done(new Error("head too large"));
    };
    const onEnd = () => done(new Error("closed"));
    const done = (err, end = 0) => {
      clearTimeout(timer);
      socket.off("data", onData).off("end", onEnd).off("error", onEnd).off("close", onEnd);
      if (err) return reject(err);
      socket.pause();
      resolve({ head: buf.subarray(0, end).toString("latin1"), rest: buf.subarray(end + 4) });
    };
    socket.on("data", onData).once("end", onEnd).once("error", onEnd).once("close", onEnd);
  });
}
async function openUpstream(host, opts, timeoutMs) {
  const raw = (0, import_node_net.connect)({ host: opts.upstream.host, port: opts.upstream.port });
  try {
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("connect timeout")), timeoutMs);
      raw.once("connect", () => (clearTimeout(t), resolve()));
      raw.once("error", (e) => (clearTimeout(t), reject(e)));
    });
    raw.write(`CONNECT ${host}:443 HTTP/1.1\r
Host: ${host}:443\r
\r
`);
    const { head, rest } = await readHead(raw, timeoutMs);
    if (!/^HTTP\/1\.[01] 200[ \r]/.test(head + "\r") || rest.length > 0) throw new Error("refused");
    const tls = (0, import_node_tls.connect)({
      socket: raw,
      servername: host,
      ALPNProtocols: ["http/1.1"],
      minVersion: "TLSv1.2",
      rejectUnauthorized: true,
      ...opts.ca ? { ca: opts.ca } : {}
    });
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("tls timeout")), timeoutMs);
      tls.once("secureConnect", () => (clearTimeout(t), resolve()));
      tls.once("error", (e) => (clearTimeout(t), reject(e)));
    });
    raw.resume();
    return tls;
  } catch (err) {
    raw.destroy();
    throw err;
  }
}
async function handle(client, ctx, opts, timeoutMs) {
  client.on("error", () => client.destroy());
  let head;
  try {
    head = await readHead(client, timeoutMs);
  } catch {
    return void client.destroy();
  }
  const host = parseConnectHead(head.head);
  if (host === null || head.rest.length > 0) return void client.end(BAD_REQUEST);
  let up;
  try {
    up = await openUpstream(host, opts, timeoutMs);
  } catch {
    return void client.end(BAD_GATEWAY);
  }
  client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
  const local = new import_node_tls.TLSSocket(client, { isServer: true, secureContext: ctx, ALPNProtocols: ["http/1.1"] });
  client.resume();
  const kill = () => {
    local.destroy();
    up.destroy();
  };
  for (const s of [local, up]) {
    s.on("error", kill).on("close", kill);
    s.setTimeout(timeoutMs, kill);
  }
  local.pipe(up);
  up.pipe(local);
}
async function startTlsForwarder(opts) {
  const timeoutMs = opts.timeoutMs ?? 3e4;
  const id = ephemeralIdentity();
  const ctx = (0, import_node_tls.createSecureContext)({ key: id.keyPem, cert: id.certPem, minVersion: "TLSv1.2" });
  const sockets = /* @__PURE__ */ new Set();
  const server = (0, import_node_net.createServer)({ pauseOnConnect: false }, (s) => {
    sockets.add(s);
    s.once("close", () => sockets.delete(s));
    void handle(s, ctx, opts, timeoutMs);
  });
  server.maxConnections = opts.maxConnections ?? 64;
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("forwarder has no port");
  return {
    port: address.port,
    spkiSha256: id.spkiSha256,
    close: () => new Promise((resolve) => {
      for (const s of sockets) s.destroy();
      server.close(() => resolve());
    })
  };
}
function derLen(n) {
  if (n < 128) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 255);
  return Buffer.from([128 | bytes.length, ...bytes]);
}
var der = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
};
var seq = (...p) => der(48, ...p);
var OID_ECDSA_SHA256 = Buffer.from("06082a8648ce3d040302", "hex");
var OID_CN = Buffer.from("0603550403", "hex");
function utcTime(d) {
  const p = (n) => String(n).padStart(2, "0");
  const s = `${p(d.getUTCFullYear() % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  return der(23, Buffer.from(s, "ascii"));
}
function pem(label, body) {
  const b64 = body.toString("base64").replace(/.{1,64}/g, "$&\n");
  return `-----BEGIN ${label}-----
${b64}-----END ${label}-----
`;
}
function ephemeralIdentity(now = /* @__PURE__ */ new Date(), commonName = "hermit-tenant-forwarder") {
  const { privateKey, publicKey } = (0, import_node_crypto.generateKeyPairSync)("ec", { namedCurve: "prime256v1" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const serial = (0, import_node_crypto.randomBytes)(16);
  serial[0] = serial[0] & 127 | 1;
  const name = seq(der(49, seq(OID_CN, der(12, Buffer.from(commonName)))));
  const tbs = seq(
    der(160, der(2, Buffer.from([2]))),
    // v3
    der(2, serial),
    seq(OID_ECDSA_SHA256),
    name,
    seq(utcTime(new Date(now.getTime() - 36e5)), utcTime(new Date(now.getTime() + 864e5))),
    name,
    spki
  );
  const signature = (0, import_node_crypto.sign)("sha256", tbs, privateKey);
  const cert = seq(tbs, seq(OID_ECDSA_SHA256), der(3, Buffer.from([0]), signature));
  return {
    keyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    certPem: pem("CERTIFICATE", cert),
    spkiSha256: (0, import_node_crypto.createHash)("sha256").update(spki).digest("base64")
  };
}

// examples/screenshot-tenant/tenant/src/url-policy.ts
var import_node_net2 = require("node:net");
var UrlPolicyError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "UrlPolicyError";
  }
};
function validateTargetUrl(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new UrlPolicyError("url is not parseable");
  }
  if (url.protocol !== "https:") throw new UrlPolicyError("only https URLs are allowed");
  if (url.username !== "" || url.password !== "") throw new UrlPolicyError("credentials in URL are not allowed");
  if (url.port !== "" && url.port !== "443") throw new UrlPolicyError("only port 443 is allowed");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if ((0, import_node_net2.isIP)(host) !== 0) throw new UrlPolicyError("IP literal hosts are not allowed");
  if (!host.includes(".")) throw new UrlPolicyError("single-label hosts are not allowed");
  return url;
}
var ALLOWED_REQUEST_PROTOCOLS = /* @__PURE__ */ new Set(["https:", "wss:", "data:", "blob:", "about:"]);
function isAllowedRequestUrl(raw) {
  try {
    return ALLOWED_REQUEST_PROTOCOLS.has(new URL(raw).protocol);
  } catch {
    return false;
  }
}

// examples/screenshot-tenant/tenant/src/browser.ts
var MAX_PNG_BYTES = 20 * 1024 * 1024;
var MAX_FULL_PAGE_HEIGHT = 16e3;
var OutputTooLargeError = class extends Error {
  constructor() {
    super("screenshot exceeds size limit");
    this.name = "OutputTooLargeError";
  }
};
function sanitizedEnv(env) {
  const blocked = /* @__PURE__ */ new Set(["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"]);
  const out = {};
  for (const [key, value] of Object.entries(env)) {
    if (value !== void 0 && !blocked.has(key)) out[key] = value;
  }
  return out;
}
function parseProxyAddress(value) {
  const match = /^([a-zA-Z0-9.-]+):([0-9]{1,5})$/.exec(value ?? "");
  const port = match ? Number(match[2]) : 0;
  if (!match || port < 1 || port > 65535) throw new Error("EGRESS_PROXY must be host:port");
  return { host: match[1], port };
}
function chromeArgs(forwarder) {
  return [
    ...stub_default.args,
    // All traffic goes through the forwarder, including requests to loopback names.
    `--proxy-server=http://127.0.0.1:${forwarder.port}`,
    "--proxy-bypass-list=<-loopback>",
    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
    `--ignore-certificate-errors-spki-list=${forwarder.spkiSha256}`,
    "--disable-quic",
    "--disable-background-networking",
    "--disable-extensions",
    "--disable-sync",
    "--no-first-run",
    "--mute-audio"
  ];
}
async function launchChrome(proxy) {
  stub_default.setGraphicsMode = false;
  const forwarder = await startTlsForwarder({ upstream: proxy });
  try {
    const browser = await stub_default.launch({
      args: await stub_default.defaultArgs({ args: chromeArgs(forwarder), headless: "shell" }),
      executablePath: await stub_default.executablePath(),
      headless: "shell",
      env: sanitizedEnv(process.env),
      defaultViewport: null,
      handleSIGINT: false,
      handleSIGTERM: false,
      handleSIGHUP: false
    });
    return new PuppeteerBrowser(browser, forwarder);
  } catch (err) {
    await forwarder.close();
    throw err;
  }
}
var PuppeteerBrowser = class {
  constructor(browser, forwarder) {
    this.browser = browser;
    this.forwarder = forwarder;
  }
  browser;
  forwarder;
  async screenshot(url, input, navTimeoutMs) {
    const session = await this.browser.target().createCDPSession();
    await session.send("Browser.setDownloadBehavior", { behavior: "deny" });
    const context = await this.browser.createBrowserContext();
    try {
      const page = await context.newPage();
      await page.setViewport({ width: input.width, height: input.height, deviceScaleFactor: 1 });
      await page.setRequestInterception(true);
      page.on("request", (request) => {
        if (isAllowedRequestUrl(request.url())) {
          void request.continue().catch(() => {
          });
        } else {
          void request.abort("blockedbyclient").catch(() => {
          });
        }
      });
      page.setDefaultNavigationTimeout(navTimeoutMs);
      await page.goto(url.toString(), { waitUntil: input.waitUntil, timeout: navTimeoutMs });
      if (input.delayMs > 0) await new Promise((resolve) => setTimeout(resolve, input.delayMs));
      let png;
      if (input.fullPage) {
        const scrollHeight = await page.evaluate(
          () => document.documentElement.scrollHeight
        );
        const height = Math.max(1, Math.min(scrollHeight, MAX_FULL_PAGE_HEIGHT));
        png = await page.screenshot({
          type: "png",
          clip: { x: 0, y: 0, width: input.width, height },
          captureBeyondViewport: true
        });
      } else {
        png = await page.screenshot({ type: "png" });
      }
      if (png.byteLength > MAX_PNG_BYTES) throw new OutputTooLargeError();
      return png;
    } finally {
      await context.close().catch(() => {
      });
    }
  }
  async close() {
    await this.browser.close().catch(() => {
    });
    await this.forwarder.close().catch(() => {
    });
  }
};

// examples/screenshot-tenant/tenant/src/envelope.ts
var TASK_TYPE = "screenshot";
var SCHEMA_VERSION = 1;
var EnvelopeError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "EnvelopeError";
  }
};
var UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
var BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function str(value, what, max) {
  if (typeof value !== "string" || value.length === 0 || value.length > max) {
    throw new EnvelopeError(`invalid ${what}`);
  }
  return value;
}
function intInRange(value, what, min, max, fallback) {
  if (value === void 0) return fallback;
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw new EnvelopeError(`invalid ${what}`);
  }
  return value;
}
var S3_HOST = /^(?:[a-z0-9.-]+\.)?s3[a-z0-9.-]*\.amazonaws\.com(?:\.cn)?$/;
function checkPresignedUrl(value, what, key) {
  const raw = str(value, what, 4096);
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new EnvelopeError(`invalid ${what}`);
  }
  if (url.protocol !== "https:" || url.username !== "" || url.password !== "" || url.port !== "" || url.hash !== "" || !S3_HOST.test(url.hostname)) {
    throw new EnvelopeError(`invalid ${what}`);
  }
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
function parsePresignedPut(value, what, key) {
  if (!isRecord(value)) throw new EnvelopeError(`invalid ${what}`);
  const url = checkPresignedUrl(value.url, what, key);
  const signed = (url.searchParams.get("X-Amz-SignedHeaders") ?? "").toLowerCase().split(";");
  if (!signed.includes("if-none-match")) throw new EnvelopeError(`invalid ${what}`);
  return { url: url.toString() };
}
function parsePresignedPost(value, what, key) {
  if (!isRecord(value)) throw new EnvelopeError(`invalid ${what}`);
  const url = checkPresignedUrl(value.url, what, null);
  const rawFields = value.fields;
  if (!isRecord(rawFields)) throw new EnvelopeError(`invalid ${what}`);
  const entries = Object.entries(rawFields);
  if (entries.length === 0 || entries.length > 32) throw new EnvelopeError(`invalid ${what}`);
  const fields = {};
  for (const [name, v] of entries) {
    if (name.length === 0 || name.length > 128 || name.toLowerCase() === "file") {
      throw new EnvelopeError(`invalid ${what}`);
    }
    fields[name] = str(v, what, 8192);
  }
  if (fields.key !== key) throw new EnvelopeError(`invalid ${what}`);
  return { url: url.toString(), fields };
}
function parseEnvelope(raw) {
  if (!isRecord(raw)) throw new EnvelopeError("invalid envelope");
  if (raw.schema_version !== SCHEMA_VERSION) {
    throw new EnvelopeError("invalid schema_version");
  }
  const taskId = str(raw.task_id, "task_id", 36);
  if (!UUID.test(taskId)) throw new EnvelopeError("invalid task_id");
  if (raw.task_type !== TASK_TYPE) throw new EnvelopeError("invalid task_type");
  let credentials;
  if (raw.credentials !== void 0) {
    const creds = raw.credentials;
    if (!isRecord(creds)) throw new EnvelopeError("invalid credentials");
    credentials = {
      accessKeyId: str(creds.access_key_id, "credentials", 128),
      secretAccessKey: str(creds.secret_access_key, "credentials", 256),
      sessionToken: str(creds.session_token, "credentials", 8192)
    };
  }
  const out = raw.output;
  if (!isRecord(out)) throw new EnvelopeError("invalid output");
  const expectedPrefix = `outputs/${TASK_TYPE}/${taskId}/`;
  let output;
  if (out.kind === "scoped") {
    const bucket = str(out.bucket, "output.bucket", 63);
    if (!BUCKET.test(bucket)) throw new EnvelopeError("invalid output.bucket");
    const prefix = str(out.prefix, "output.prefix", 256);
    if (prefix !== expectedPrefix) throw new EnvelopeError("invalid output.prefix");
    if (credentials === void 0) throw new EnvelopeError("invalid credentials");
    output = { kind: "scoped", bucket, prefix };
  } else if (out.kind === "presigned") {
    const claim = parsePresignedPut(out.claim, "output.claim", `${expectedPrefix}_started`);
    const objects = Array.isArray(out.objects) ? out.objects : [];
    if (objects.length !== 2) throw new EnvelopeError("invalid output.objects");
    const screenshotKey = `${expectedPrefix}screenshot.png`;
    const statusKey = `${expectedPrefix}_status.json`;
    const keyOf = (o) => isRecord(o) && isRecord(o.fields) ? o.fields.key : void 0;
    const find = (key) => objects.filter((o) => keyOf(o) === key);
    const shot = find(screenshotKey);
    const stat = find(statusKey);
    if (shot.length !== 1 || stat.length !== 1) throw new EnvelopeError("invalid output.objects");
    output = {
      kind: "presigned",
      claim,
      screenshot: parsePresignedPost(shot[0], "output.objects", screenshotKey),
      status: parsePresignedPost(stat[0], "output.objects", statusKey)
    };
  } else {
    throw new EnvelopeError("invalid output");
  }
  const inp = raw.input;
  if (!isRecord(inp)) throw new EnvelopeError("invalid input");
  let input;
  if (inp.kind === "inline") {
    if (typeof inp.data_b64 !== "string" || !BASE64.test(inp.data_b64)) {
      throw new EnvelopeError("invalid input");
    }
    input = { kind: "inline", data: Buffer.from(inp.data_b64, "base64") };
  } else if (inp.kind === "s3") {
    input = { kind: "s3" };
  } else {
    throw new EnvelopeError("invalid input");
  }
  return { taskId, credentials, output, input };
}
var BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
var InputError = class extends Error {
  constructor() {
    super("invalid input");
    this.name = "InputError";
  }
};
function parseScreenshotInput(input) {
  if (input.kind !== "inline") throw new InputError();
  let inp;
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
    if (inp.full_page !== void 0 && typeof inp.full_page !== "boolean") throw new InputError();
    return {
      url,
      width: intInRange(inp.width, "input.width", 320, 3840, 1280),
      height: intInRange(inp.height, "input.height", 200, 4e3, 800),
      fullPage: inp.full_page === true,
      waitUntil,
      delayMs: intInRange(inp.delay_ms, "input.delay_ms", 0, 5e3, 0)
    };
  } catch {
    throw new InputError();
  }
}

// examples/screenshot-tenant/tenant/src/output.ts
var import_client_s3 = require("@aws-sdk/client-s3");
function createS3(credentials, region) {
  return new import_client_s3.S3Client({ region, credentials, maxAttempts: 3 });
}
var BASE_ERROR_CODES = ["INVALID_INPUT", "TIMEOUT", "OUTPUT_TOO_LARGE", "INTERNAL"];
var EXTENDED_ERROR_CODES = ["INVALID_URL", "NAVIGATION_FAILED"];
var MARKER_ERROR_CODES = [...BASE_ERROR_CODES, ...EXTENDED_ERROR_CODES];
function markerBody(marker) {
  if (marker.status === "ok") return JSON.stringify({ status: "ok" });
  if (!marker.error_code || !MARKER_ERROR_CODES.includes(marker.error_code)) {
    throw new Error("invalid marker error code");
  }
  return JSON.stringify({ status: "error", error_code: marker.error_code });
}
var OutputWriter = class {
  constructor(s3, bucket, prefix) {
    this.s3 = s3;
    this.bucket = bucket;
    this.prefix = prefix;
  }
  s3;
  bucket;
  prefix;
  /**
   * Claims this task by creating `_started` with a conditional write. At-least-once async delivery
   * can run the same task in a second execution environment; only one environment wins the claim.
   */
  async claim() {
    try {
      await this.s3.send(
        new import_client_s3.PutObjectCommand({
          Bucket: this.bucket,
          Key: `${this.prefix}_started`,
          Body: "",
          IfNoneMatch: "*"
        })
      );
      return true;
    } catch (err) {
      const e = err;
      const code = e.$metadata?.httpStatusCode;
      if (e.name === "PreconditionFailed" || code === 412 || code === 409) return false;
      throw err;
    }
  }
  async putScreenshot(png) {
    await this.s3.send(
      new import_client_s3.PutObjectCommand({
        Bucket: this.bucket,
        Key: `${this.prefix}screenshot.png`,
        Body: png,
        ContentType: "image/png"
      })
    );
  }
  async putStatus(marker) {
    await this.s3.send(
      new import_client_s3.PutObjectCommand({
        Bucket: this.bucket,
        Key: `${this.prefix}_status.json`,
        Body: markerBody(marker),
        ContentType: "application/json"
      })
    );
  }
};
var UploadError = class extends Error {
  constructor() {
    super("upload failed");
    this.name = "UploadError";
  }
};
var REQUEST_TIMEOUT_MS = 3e4;
var PresignedOutputWriter = class {
  constructor(claimTarget, screenshotTarget, statusTarget, doFetch = fetch) {
    this.claimTarget = claimTarget;
    this.screenshotTarget = screenshotTarget;
    this.statusTarget = statusTarget;
    this.doFetch = doFetch;
  }
  claimTarget;
  screenshotTarget;
  statusTarget;
  doFetch;
  async claim() {
    let status;
    try {
      ({ status } = await this.doFetch(this.claimTarget.url, {
        method: "PUT",
        headers: { "If-None-Match": "*" },
        body: "",
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
      }));
    } catch {
      throw new UploadError();
    }
    if (status >= 200 && status < 300) return true;
    if (status === 412 || status === 409) return false;
    throw new UploadError();
  }
  async putScreenshot(png) {
    await this.post(this.screenshotTarget, new Blob([png], { type: "image/png" }));
  }
  async putStatus(marker) {
    await this.post(this.statusTarget, new Blob([markerBody(marker)], { type: "application/json" }));
  }
  async post(target, file) {
    const form = new FormData();
    for (const [name, value] of Object.entries(target.fields)) form.append(name, value);
    form.append("file", file, "upload");
    let status;
    try {
      ({ status } = await this.doFetch(target.url, {
        method: "POST",
        body: form,
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
      }));
    } catch {
      throw new UploadError();
    }
    if (status < 200 || status >= 300) throw new UploadError();
  }
};

// examples/screenshot-tenant/tenant/src/handler.ts
var MIN_NAV_TIMEOUT_MS = 5e3;
var MAX_NAV_TIMEOUT_MS = 6e4;
var defaultDeps = {
  createOutput: (envelope) => {
    const o = envelope.output;
    if (o.kind === "presigned") {
      return new PresignedOutputWriter(o.claim, o.screenshot, o.status);
    }
    const credentials = envelope.credentials;
    if (!credentials) throw new Error("missing credentials");
    return new OutputWriter(
      createS3(credentials, process.env.AWS_REGION ?? "us-east-1"),
      o.bucket,
      o.prefix
    );
  },
  launchBrowser: () => launchChrome(parseProxyAddress(process.env.EGRESS_PROXY)),
  reserveMs: 15e3,
  // Lambda exposes the tenant ID on the context object. The property name is taken from the
  // docs for tenant isolation; the Node.js context page does not list it, so it is read defensively.
  tenantIdFrom: (context) => {
    const c = context;
    const value = c.tenantId ?? c.tenant_id;
    return typeof value === "string" ? value : void 0;
  }
};
function createHandler(deps) {
  let used = false;
  return async function handler3(event, context) {
    if (used) return { ok: false, code: "ALREADY_USED" };
    used = true;
    let envelope;
    try {
      envelope = parseEnvelope(event);
    } catch (err) {
      if (!(err instanceof EnvelopeError)) throw err;
      return { ok: false, code: "INVALID_ENVELOPE" };
    }
    const contextTenantId = deps.tenantIdFrom(context);
    if (contextTenantId === void 0 || contextTenantId !== envelope.taskId) {
      return { ok: false, code: "TENANT_MISMATCH" };
    }
    let out;
    try {
      out = deps.createOutput(envelope);
      if (!await out.claim()) return { ok: false, code: "DUPLICATE" };
    } catch {
      return { ok: false, code: "INTERNAL" };
    }
    let browser;
    let code = "OK";
    let stage = "input";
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
      return { ok: false, code: "INTERNAL" };
    }
    return code === "OK" ? { ok: true, code } : { ok: false, code, stage };
  };
}
var DeadlineError = class extends Error {
  constructor() {
    super("deadline exceeded");
    this.name = "DeadlineError";
  }
};
function withDeadline(promise, ms) {
  if (ms <= 0) return Promise.reject(new DeadlineError());
  let timer;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new DeadlineError()), ms);
  });
  return Promise.race([promise, deadline]).finally(() => clearTimeout(timer));
}
function classify(err) {
  if (err instanceof InputError) return "INVALID_INPUT";
  if (err instanceof UrlPolicyError) return "INVALID_URL";
  if (err instanceof OutputTooLargeError) return "OUTPUT_TOO_LARGE";
  if (err instanceof DeadlineError) return "TIMEOUT";
  const e = err;
  if (e?.name === "TimeoutError") return "TIMEOUT";
  if (typeof e?.message === "string" && e.message.includes("net::ERR_")) return "NAVIGATION_FAILED";
  return "INTERNAL";
}
var handler = createHandler(defaultDeps);

// infra/verify/a2/node-entry.ts
var real = createHandler({
  ...defaultDeps,
  createOutput: () => ({
    claim: async () => false,
    putScreenshot: async () => {
    },
    putStatus: async () => {
    }
  }),
  launchBrowser: async () => {
    throw new Error("not used");
  }
});
var handler2 = async (event, context) => {
  if (event && event.probe === true) {
    const keys = Object.keys(context).sort();
    const proto = Object.getOwnPropertyNames(Object.getPrototypeOf(context) ?? {}).sort();
    return {
      runtime: process.version,
      keys,
      proto,
      tenantId: context.tenantId ?? null,
      tenant_id: context.tenant_id ?? null,
      awsRequestId: context.awsRequestId
    };
  }
  return real(event, context);
};
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  handler
});
