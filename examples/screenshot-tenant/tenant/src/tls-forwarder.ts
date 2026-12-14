import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import { createServer, connect as netConnect, isIP, type Server, type Socket } from "node:net";
import { TLSSocket, connect as tlsConnect, createSecureContext, type SecureContext } from "node:tls";

/**
 * In-tenant TLS forwarder (task 13.7). Chromium's headless shell always sends a GREASE Encrypted
 * Client Hello extension and has no switch to turn it off, while the egress proxy refuses any
 * ClientHello that carries ECH (R-PRX-05). So Chrome does not talk TLS to the internet itself:
 *
 *   Chrome --CONNECT--> forwarder (127.0.0.1) --CONNECT--> egress proxy --> allowlisted host
 *          TLS to an ephemeral key            Node TLS (no ECH), certificate verified
 *
 * The forwarder terminates Chrome's TLS with a key generated per launch and never written to
 * disk. Chrome trusts only that key (`--ignore-certificate-errors-spki-list`). The forwarder then
 * opens its own TLS session to the real host through the egress proxy, with SNI equal to the
 * CONNECT host, and verifies the server certificate against the CA store (`rejectUnauthorized`).
 * The egress proxy still sees only the CONNECT host and SNI and still decides what is reachable.
 * Plaintext exists only inside this process. Nothing is logged.
 */
export interface Upstream {
  host: string;
  port: number;
}
export interface ForwarderOptions {
  upstream: Upstream;
  /** Trust anchors for the upstream certificate. Default: Node's CA store. For tests. */
  ca?: string | Buffer | Array<string | Buffer>;
  maxConnections?: number;
  /** Header read, upstream handshake and idle timeout per connection. */
  timeoutMs?: number;
}
export interface Forwarder {
  /** Port on 127.0.0.1 that Chrome uses as its HTTP proxy. */
  port: number;
  /** base64(SHA-256(SubjectPublicKeyInfo)) of the ephemeral key, for Chrome's SPKI list. */
  spkiSha256: string;
  close(): Promise<void>;
}

const MAX_HEAD_BYTES = 8192;
const HOST = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const BAD_GATEWAY = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const BAD_REQUEST = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/** `CONNECT host:443 HTTP/1.x` with a multi-label DNS host. Anything else is refused. */
export function parseConnectHead(head: string): string | null {
  const line = head.split("\r\n", 1)[0] ?? "";
  const m = /^CONNECT ([^\s:]+):443 HTTP\/1\.[01]$/.exec(line);
  if (!m) return null;
  const host = m[1]!.toLowerCase();
  if (isIP(host) !== 0 || !HOST.test(host)) return null;
  return host;
}

/** Reads bytes up to the end of an HTTP head. Rejects on overflow, timeout, or early close. */
function readHead(socket: Socket, timeoutMs: number): Promise<{ head: string; rest: Buffer }> {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => done(new Error("head timeout")), timeoutMs);
    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf("\r\n\r\n");
      if (end >= 0) return done(null, end);
      if (buf.length > MAX_HEAD_BYTES) done(new Error("head too large"));
    };
    const onEnd = () => done(new Error("closed"));
    const done = (err: Error | null, end = 0) => {
      clearTimeout(timer);
      socket.off("data", onData).off("end", onEnd).off("error", onEnd).off("close", onEnd);
      if (err) return reject(err);
      socket.pause();
      resolve({ head: buf.subarray(0, end).toString("latin1"), rest: buf.subarray(end + 4) });
    };
    socket.on("data", onData).once("end", onEnd).once("error", onEnd).once("close", onEnd);
  });
}

/** CONNECT through the egress proxy, then a verified TLS session to `host` with SNI = host. */
async function openUpstream(host: string, opts: ForwarderOptions, timeoutMs: number): Promise<TLSSocket> {
  const raw = netConnect({ host: opts.upstream.host, port: opts.upstream.port });
  try {
    await new Promise<void>((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("connect timeout")), timeoutMs);
      raw.once("connect", () => (clearTimeout(t), resolve()));
      raw.once("error", (e) => (clearTimeout(t), reject(e)));
    });
    raw.write(`CONNECT ${host}:443 HTTP/1.1\r\nHost: ${host}:443\r\n\r\n`);
    const { head, rest } = await readHead(raw, timeoutMs);
    // The egress proxy waits for the ClientHello, so nothing may follow its 200.
    if (!/^HTTP\/1\.[01] 200[ \r]/.test(head + "\r") || rest.length > 0) throw new Error("refused");
    const tls = tlsConnect({
      socket: raw,
      servername: host,
      ALPNProtocols: ["http/1.1"],
      minVersion: "TLSv1.2",
      rejectUnauthorized: true,
      ...(opts.ca ? { ca: opts.ca } : {}),
    });
    await new Promise<void>((resolve, reject) => {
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

async function handle(client: Socket, ctx: SecureContext, opts: ForwarderOptions, timeoutMs: number) {
  client.on("error", () => client.destroy());
  let head: { head: string; rest: Buffer };
  try {
    head = await readHead(client, timeoutMs);
  } catch {
    return void client.destroy();
  }
  const host = parseConnectHead(head.head);
  // Chrome waits for the 200 before sending its ClientHello; extra bytes mean a confused client.
  if (host === null || head.rest.length > 0) return void client.end(BAD_REQUEST);
  let up: TLSSocket;
  try {
    up = await openUpstream(host, opts, timeoutMs);
  } catch {
    // Refused by the egress proxy, unreachable, or the certificate did not verify: Chrome
    // reports ERR_TUNNEL_CONNECTION_FAILED, which the handler maps to NAVIGATION_FAILED.
    return void client.end(BAD_GATEWAY);
  }
  client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
  const local = new TLSSocket(client, { isServer: true, secureContext: ctx, ALPNProtocols: ["http/1.1"] });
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

export async function startTlsForwarder(opts: ForwarderOptions): Promise<Forwarder> {
  const timeoutMs = opts.timeoutMs ?? 30_000;
  const id = ephemeralIdentity();
  const ctx = createSecureContext({ key: id.keyPem, cert: id.certPem, minVersion: "TLSv1.2" });
  const sockets = new Set<Socket>();
  const server: Server = createServer({ pauseOnConnect: false }, (s) => {
    sockets.add(s);
    s.once("close", () => sockets.delete(s));
    void handle(s, ctx, opts, timeoutMs);
  });
  server.maxConnections = opts.maxConnections ?? 64;
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("forwarder has no port");
  return {
    port: address.port,
    spkiSha256: id.spkiSha256,
    close: () =>
      new Promise<void>((resolve) => {
        for (const s of sockets) s.destroy();
        server.close(() => resolve());
      }),
  };
}

// ---------------------------------------------------------------------------------------------
// Ephemeral self-signed certificate (ECDSA P-256), DER-encoded by hand: Node can create keys
// but not certificates, and the tenant adds no dependency for it. Chrome accepts it only because
// its key is pinned; the name and dates carry no meaning.
// ---------------------------------------------------------------------------------------------
function derLen(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const der = (tag: number, ...parts: Buffer[]) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
};
const seq = (...p: Buffer[]) => der(0x30, ...p);
const OID_ECDSA_SHA256 = Buffer.from("06082a8648ce3d040302", "hex");
const OID_CN = Buffer.from("0603550403", "hex");
function utcTime(d: Date): Buffer {
  const p = (n: number) => String(n).padStart(2, "0");
  const s = `${p(d.getUTCFullYear() % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}` +
    `${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  return der(0x17, Buffer.from(s, "ascii"));
}
function pem(label: string, body: Buffer): string {
  const b64 = body.toString("base64").replace(/.{1,64}/g, "$&\n");
  return `-----BEGIN ${label}-----\n${b64}-----END ${label}-----\n`;
}

export interface EphemeralIdentity {
  keyPem: string;
  certPem: string;
  spkiSha256: string;
}
export function ephemeralIdentity(now = new Date(), commonName = "hermit-tenant-forwarder"): EphemeralIdentity {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const serial = randomBytes(16);
  serial[0] = (serial[0]! & 0x7f) | 0x01; // positive and minimal
  const name = seq(der(0x31, seq(OID_CN, der(0x0c, Buffer.from(commonName)))));
  const tbs = seq(
    der(0xa0, der(0x02, Buffer.from([2]))), // v3
    der(0x02, serial),
    seq(OID_ECDSA_SHA256),
    name,
    seq(utcTime(new Date(now.getTime() - 3_600_000)), utcTime(new Date(now.getTime() + 86_400_000))),
    name,
    spki,
  );
  const signature = sign("sha256", tbs, privateKey as KeyObject); // DER ECDSA signature
  const cert = seq(tbs, seq(OID_ECDSA_SHA256), der(0x03, Buffer.from([0]), signature));
  return {
    keyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    certPem: pem("CERTIFICATE", cert),
    spkiSha256: createHash("sha256").update(spki).digest("base64"),
  };
}
