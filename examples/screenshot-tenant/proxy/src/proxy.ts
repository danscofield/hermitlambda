import * as dns from "node:dns/promises";
import * as net from "node:net";
import { DomainAllowlist, normalizeHost } from "./allowlist";
import { isPublicAddress } from "./ip";
import { parseClientHello } from "./sni";

/**
 * HTTPS-only egress proxy with domain allowlisting at two points:
 *   1. the CONNECT authority (host:port) the client asks for, and
 *   2. the SNI in the TLS ClientHello that follows, which must equal the CONNECT host.
 * Traffic is never decrypted. Destination addresses are resolved by the proxy, must be public,
 * and the connection is made to the checked address (no second DNS lookup).
 *
 * Limits of this design: only the CONNECT host and SNI are visible. The HTTP Host header inside
 * the TLS session is not, so a destination that serves other sites on the same IP can still be
 * addressed by an allowlisted name. Encrypted Client Hello is refused.
 */

export interface Limits {
  headerTimeoutMs: number;
  helloTimeoutMs: number;
  connectTimeoutMs: number;
  idleTimeoutMs: number;
  maxDurationMs: number;
  maxConnections: number;
  maxBytesPerConnection: number;
}

export const DEFAULT_LIMITS: Limits = {
  headerTimeoutMs: 10_000,
  helloTimeoutMs: 10_000,
  connectTimeoutMs: 10_000,
  idleTimeoutMs: 60_000,
  maxDurationMs: 5 * 60_000,
  maxConnections: 512,
  maxBytesPerConnection: 256 * 1024 * 1024,
};

export interface LogEvent {
  ts: string;
  event: "allow" | "deny" | "close";
  reason?: string;
  host?: string;
  port?: number;
  sni?: string;
  ip?: string;
  bytesUp?: number;
  bytesDown?: number;
  durationMs?: number;
}

export interface ProxyOptions {
  allowlist: DomainAllowlist;
  allowedPorts?: readonly number[];
  limits?: Partial<Limits>;
  log?: (event: LogEvent) => void;
  /** Test hooks. Production uses the defaults. */
  resolve?: (host: string) => Promise<string[]>;
  isAddressAllowed?: (ip: string) => boolean;
  connectOverride?: (ip: string, port: number) => { host: string; port: number };
}

const MAX_HEADER_BYTES = 8192;
const MAX_HELLO_BYTES = 5 + 16384;

class Deny extends Error {
  constructor(
    readonly status: number,
    readonly reason: string,
    readonly extra: Partial<LogEvent> = {},
  ) {
    super(reason);
  }
}

export function createProxyServer(options: ProxyOptions): net.Server {
  const limits: Limits = { ...DEFAULT_LIMITS, ...options.limits };
  const allowedPorts = options.allowedPorts ?? [443];
  const log =
    options.log ?? ((e: LogEvent) => process.stdout.write(JSON.stringify(e) + "\n"));
  const emit = (e: Omit<LogEvent, "ts">) => log({ ts: new Date().toISOString(), ...e });
  const resolve = options.resolve ?? defaultResolve;
  const addressAllowed = options.isAddressAllowed ?? isPublicAddress;
  let active = 0;

  const server = net.createServer({ pauseOnConnect: false }, (client) => {
    if (active >= limits.maxConnections) {
      client.destroy();
      return;
    }
    active++;
    client.once("close", () => active--);
    client.on("error", () => client.destroy());
    client.setNoDelay(true);

    handle(client).catch((err: unknown) => {
      if (err instanceof Deny) {
        emit({ event: "deny", reason: err.reason, ...err.extra });
        if (!client.destroyed && err.status > 0) {
          client.end(`HTTP/1.1 ${err.status} ${statusText(err.status)}\r\nConnection: close\r\n\r\n`);
        } else {
          client.destroy();
        }
      } else {
        emit({ event: "deny", reason: "internal-error" });
        client.destroy();
      }
    });
  });

  async function handle(client: net.Socket): Promise<void> {
    // 1. Read the CONNECT request.
    const head = await readHead(client, limits.headerTimeoutMs);
    const target = parseConnect(head.line);
    const host = normalizeHost(target.host);
    if (host === null) throw new Deny(403, "bad-host", { host: truncate(target.host) });
    if (!options.allowlist.matches(host)) throw new Deny(403, "host-not-allowed", { host });
    if (!allowedPorts.includes(target.port)) {
      throw new Deny(403, "port-not-allowed", { host, port: target.port });
    }

    // 2. Resolve and vet the destination address ourselves.
    let addresses: string[];
    try {
      addresses = await resolve(host);
    } catch {
      throw new Deny(502, "dns-failed", { host });
    }
    if (addresses.length === 0) throw new Deny(502, "dns-empty", { host });
    if (!addresses.every((a) => addressAllowed(a))) {
      throw new Deny(403, "address-not-allowed", { host });
    }
    const ip = addresses.find((a) => net.isIPv4(a)) ?? addresses[0]!;

    // 3. Tell the client to start TLS, then inspect the ClientHello before connecting upstream.
    client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    const hello = await readClientHello(client, head.rest, limits.helloTimeoutMs, {
      host,
      port: target.port,
    });
    if (hello.ech) throw new Deny(0, "ech-not-allowed", { host, port: target.port });
    if (hello.sni === undefined) throw new Deny(0, "sni-missing", { host, port: target.port });
    const sni = normalizeHost(hello.sni);
    if (sni === null || sni !== host) {
      throw new Deny(0, "sni-mismatch", { host, port: target.port, sni: truncate(hello.sni) });
    }

    // 4. Connect to the vetted address and splice.
    const dest = options.connectOverride?.(ip, target.port) ?? { host: ip, port: target.port };
    const upstream = await connectUpstream(dest.host, dest.port, limits.connectTimeoutMs, {
      host,
      port: target.port,
      ip,
    });
    emit({ event: "allow", host, port: target.port, sni, ip });
    splice(client, upstream, hello.raw, { host, port: target.port, sni, ip });
  }

  function splice(
    client: net.Socket,
    upstream: net.Socket,
    firstBytes: Buffer,
    meta: { host: string; port: number; sni: string; ip: string },
  ): void {
    const started = Date.now();
    let bytesUp = firstBytes.length;
    let bytesDown = 0;
    let closed = false;

    const finish = (reason?: string) => {
      if (closed) return;
      closed = true;
      clearTimeout(maxDuration);
      client.destroy();
      upstream.destroy();
      emit({
        event: "close",
        ...(reason ? { reason } : {}),
        ...meta,
        bytesUp,
        bytesDown,
        durationMs: Date.now() - started,
      });
    };

    const maxDuration = setTimeout(() => finish("max-duration"), limits.maxDurationMs);
    client.setTimeout(limits.idleTimeoutMs, () => finish("idle-timeout"));
    upstream.setTimeout(limits.idleTimeoutMs, () => finish("idle-timeout"));
    client.on("error", () => finish("client-error"));
    upstream.on("error", () => finish("upstream-error"));
    client.on("close", () => finish());
    upstream.on("close", () => finish());

    client.on("data", (chunk: Buffer) => {
      bytesUp += chunk.length;
      if (bytesUp + bytesDown > limits.maxBytesPerConnection) finish("byte-limit");
    });
    upstream.on("data", (chunk: Buffer) => {
      bytesDown += chunk.length;
      if (bytesUp + bytesDown > limits.maxBytesPerConnection) finish("byte-limit");
    });

    upstream.write(firstBytes);
    client.pipe(upstream);
    upstream.pipe(client);
  }

  return server;
}

async function defaultResolve(host: string): Promise<string[]> {
  const results = await dns.lookup(host, { all: true, verbatim: true });
  return results.map((r) => r.address);
}

function statusText(status: number): string {
  switch (status) {
    case 403:
      return "Forbidden";
    case 405:
      return "Method Not Allowed";
    case 400:
      return "Bad Request";
    case 502:
      return "Bad Gateway";
    default:
      return "Error";
  }
}

function truncate(value: string, max = 128): string {
  return value.length > max ? value.slice(0, max) + "..." : value;
}

function parseConnect(line: string): { host: string; port: number } {
  const match = /^CONNECT ([^\s]+) HTTP\/1\.[01]$/.exec(line);
  if (match === null) throw new Deny(405, "method-not-allowed");
  const authority = match[1]!;
  if (authority.startsWith("[")) throw new Deny(403, "ip-literal-not-allowed");
  const colon = authority.lastIndexOf(":");
  if (colon <= 0) throw new Deny(400, "missing-port");
  const portText = authority.slice(colon + 1);
  if (!/^[0-9]{1,5}$/.test(portText)) throw new Deny(400, "bad-port");
  const port = Number(portText);
  if (port < 1 || port > 65535) throw new Deny(400, "bad-port");
  return { host: authority.slice(0, colon), port };
}

/** Reads up to the end of the HTTP header block. Returns the request line and any extra bytes. */
function readHead(
  socket: net.Socket,
  timeoutMs: number,
): Promise<{ line: string; rest: Buffer }> {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => done(new Deny(0, "header-timeout")), timeoutMs);
    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf("\r\n\r\n");
      if (end !== -1) {
        const line = buf.subarray(0, buf.indexOf("\r\n")).toString("latin1");
        done(undefined, { line, rest: buf.subarray(end + 4) });
      } else if (buf.length > MAX_HEADER_BYTES) {
        done(new Deny(400, "header-too-large"));
      }
    };
    const onClose = () => done(new Deny(0, "closed-before-request"));
    function done(err?: Deny, value?: { line: string; rest: Buffer }) {
      clearTimeout(timer);
      socket.removeListener("data", onData);
      socket.removeListener("close", onClose);
      socket.pause();
      if (err) reject(err);
      else resolve(value!);
    }
    socket.on("data", onData);
    socket.once("close", onClose);
    socket.resume();
  });
}

/** Buffers the client's first TLS record and parses it. */
function readClientHello(
  socket: net.Socket,
  initial: Buffer,
  timeoutMs: number,
  meta: { host: string; port: number },
): Promise<{ sni: string | undefined; ech: boolean; raw: Buffer }> {
  return new Promise((resolve, reject) => {
    let buf = initial;
    const timer = setTimeout(() => done(new Deny(0, "hello-timeout", meta)), timeoutMs);
    const check = () => {
      const result = parseClientHello(buf);
      if (result.status === "invalid") return done(new Deny(0, `bad-client-hello:${result.reason}`, meta));
      if (result.status === "ok") return done(undefined, { sni: result.sni, ech: result.ech, raw: buf });
      if (buf.length > MAX_HELLO_BYTES) return done(new Deny(0, "hello-too-large", meta));
    };
    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      check();
    };
    const onClose = () => done(new Deny(0, "closed-before-hello", meta));
    function done(err?: Deny, value?: { sni: string | undefined; ech: boolean; raw: Buffer }) {
      clearTimeout(timer);
      socket.removeListener("data", onData);
      socket.removeListener("close", onClose);
      socket.pause();
      if (err) reject(err);
      else resolve(value!);
    }
    socket.on("data", onData);
    socket.once("close", onClose);
    socket.resume();
    check();
  });
}

function connectUpstream(
  host: string,
  port: number,
  timeoutMs: number,
  meta: { host: string; port: number; ip: string },
): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host, port });
    const timer = setTimeout(() => fail("upstream-timeout"), timeoutMs);
    const fail = (reason: string) => {
      clearTimeout(timer);
      socket.destroy();
      reject(new Deny(0, reason, meta));
    };
    socket.once("connect", () => {
      clearTimeout(timer);
      socket.removeAllListeners("error");
      socket.setNoDelay(true);
      resolve(socket);
    });
    socket.once("error", () => fail("upstream-connect-failed"));
  });
}
