import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { connect as netConnect, createServer as netServer, type AddressInfo, type Socket } from "node:net";
import test from "node:test";
import { connect as tlsConnect, createServer as tlsServer } from "node:tls";
import { ephemeralIdentity, parseConnectHead, startTlsForwarder } from "../src/tls-forwarder";

const port = (s: { address(): AddressInfo | string | null }) => (s.address() as AddressInfo).port;

/** An HTTPS origin for `site.test`, and a CONNECT proxy that only lets `site.test` through. */
async function fixture() {
  const origin = ephemeralIdentity(new Date(), "site.test");
  const seenSni: (string | false | null)[] = [];
  const https = tlsServer({ key: origin.keyPem, cert: origin.certPem }, (s) => {
    seenSni.push(s.servername);
    s.end("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
  });
  https.listen(0, "127.0.0.1");
  await once(https, "listening");
  const egress = netServer((c) => {
    c.once("data", (d) => {
      if (!d.toString().startsWith("CONNECT site.test:443 ")) return void c.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      const up = netConnect(port(https), "127.0.0.1", () => {
        c.write("HTTP/1.1 200 OK\r\n\r\n");
        c.pipe(up).pipe(c);
      });
    });
  });
  egress.listen(0, "127.0.0.1");
  await once(egress, "listening");
  const close = () => (https.close(), egress.close());
  return { origin, seenSni, egressPort: port(egress), close };
}

/** Stand-in for Chrome: CONNECT through the forwarder and return the status line. */
async function connectVia(fwdPort: number, host: string): Promise<{ status: string; sock: Socket }> {
  const sock = netConnect(fwdPort, "127.0.0.1");
  await once(sock, "connect");
  sock.write(`CONNECT ${host}:443 HTTP/1.1\r\nHost: ${host}:443\r\n\r\n`);
  const [d] = (await once(sock, "data")) as [Buffer];
  return { status: d.toString().split("\r\n")[0]!, sock };
}

test("forwards a pinned TLS session to the origin with SNI equal to the CONNECT host", async () => {
  const f = await fixture();
  const fwd = await startTlsForwarder({ upstream: { host: "127.0.0.1", port: f.egressPort }, ca: f.origin.certPem });
  try {
    const { status, sock } = await connectVia(fwd.port, "site.test");
    assert.match(status, /^HTTP\/1\.1 200 /);
    const tls = tlsConnect({ socket: sock, servername: "site.test", rejectUnauthorized: false });
    await once(tls, "secureConnect");
    const spki = tls.getPeerX509Certificate()!.publicKey.export({ type: "spki", format: "der" });
    assert.equal(createHash("sha256").update(spki).digest("base64"), fwd.spkiSha256);
    tls.write("GET / HTTP/1.1\r\nHost: site.test\r\n\r\n");
    let body = "";
    for await (const c of tls) body += c;
    assert.match(body, /hello$/);
    assert.deepEqual(f.seenSni, ["site.test"]);
  } finally {
    await fwd.close();
    f.close();
  }
});

test("a refusal by the egress proxy or an unverifiable origin certificate gives 502", async () => {
  const f = await fixture();
  const trusting = await startTlsForwarder({ upstream: { host: "127.0.0.1", port: f.egressPort }, ca: f.origin.certPem });
  const untrusting = await startTlsForwarder({ upstream: { host: "127.0.0.1", port: f.egressPort }, ca: ephemeralIdentity().certPem });
  try {
    assert.match((await connectVia(trusting.port, "other.test")).status, /^HTTP\/1\.1 502 /);
    assert.match((await connectVia(untrusting.port, "site.test")).status, /^HTTP\/1\.1 502 /);
  } finally {
    await trusting.close();
    await untrusting.close();
    f.close();
  }
});

test("only CONNECT to a multi-label DNS host on 443 is accepted", () => {
  assert.equal(parseConnectHead("CONNECT Example.COM:443 HTTP/1.1\r\nHost: x"), "example.com");
  for (const bad of [
    "CONNECT 10.0.0.1:443 HTTP/1.1", "CONNECT example.com:80 HTTP/1.1", "GET http://example.com/ HTTP/1.1",
    "CONNECT localhost:443 HTTP/1.1", "CONNECT [::1]:443 HTTP/1.1", "CONNECT exa_mple.com:443 HTTP/1.1",
  ]) assert.equal(parseConnectHead(bad), null, bad);
});

test("the ephemeral certificate parses, is self-signed, and its SPKI hash is reported", () => {
  const id = ephemeralIdentity();
  const x = new X509Certificate(id.certPem);
  assert.ok(x.verify(x.publicKey));
  const spki = x.publicKey.export({ type: "spki", format: "der" });
  assert.equal(createHash("sha256").update(spki).digest("base64"), id.spkiSha256);
});

test("Chrome is pointed only at the loopback forwarder and resolves no names (R-SHOT-02)", async () => {
  const { chromeArgs } = await import("../src/browser");
  const args = chromeArgs({ port: 4321, spkiSha256: "abc=" });
  assert.ok(args.includes("--proxy-server=http://127.0.0.1:4321"));
  assert.ok(args.includes("--proxy-bypass-list=<-loopback>"));
  assert.ok(args.includes("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"));
  assert.ok(args.includes("--ignore-certificate-errors-spki-list=abc="));
  assert.ok(!args.some((a) => a.startsWith("--ignore-certificate-errors") && !a.includes("spki-list")));
});
