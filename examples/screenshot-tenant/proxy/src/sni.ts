/**
 * Minimal TLS ClientHello parser. It extracts the SNI host name and detects Encrypted Client Hello
 * (ECH), which would hide the real destination behind a decoy outer SNI. It never decrypts anything.
 */

export type ClientHelloResult =
  | { status: "need-more" }
  | { status: "invalid"; reason: string }
  | {
      status: "ok";
      /** Server name from the SNI extension, undefined when the extension is absent. */
      sni: string | undefined;
      /** True if an ECH (or legacy ESNI) extension is present. */
      ech: boolean;
    };

const MAX_RECORD = 16384; // TLS plaintext record limit
const EXT_SERVER_NAME = 0x0000;
const EXT_ECH = 0xfe0d;
const EXT_ESNI_LEGACY = 0xffce;

class Reader {
  private pos = 0;
  constructor(private readonly buf: Buffer) {}
  get remaining(): number {
    return this.buf.length - this.pos;
  }
  u8(): number {
    if (this.remaining < 1) throw new RangeError("short");
    return this.buf[this.pos++]!;
  }
  u16(): number {
    if (this.remaining < 2) throw new RangeError("short");
    const v = this.buf.readUInt16BE(this.pos);
    this.pos += 2;
    return v;
  }
  u24(): number {
    if (this.remaining < 3) throw new RangeError("short");
    const v = this.buf.readUIntBE(this.pos, 3);
    this.pos += 3;
    return v;
  }
  bytes(n: number): Buffer {
    if (n < 0 || this.remaining < n) throw new RangeError("short");
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  skip(n: number): void {
    this.bytes(n);
  }
}

/**
 * Parses the first TLS record of a connection. Returns "need-more" until the whole record has
 * been buffered. A ClientHello split across several TLS records is rejected as invalid.
 */
export function parseClientHello(data: Buffer): ClientHelloResult {
  if (data.length < 5) return { status: "need-more" };
  if (data[0] !== 0x16) return { status: "invalid", reason: "not-handshake-record" };
  if (data[1] !== 0x03) return { status: "invalid", reason: "bad-record-version" };
  const recordLength = data.readUInt16BE(3);
  if (recordLength === 0 || recordLength > MAX_RECORD) {
    return { status: "invalid", reason: "bad-record-length" };
  }
  if (data.length < 5 + recordLength) return { status: "need-more" };

  try {
    const record = new Reader(data.subarray(5, 5 + recordLength));
    if (record.u8() !== 0x01) return { status: "invalid", reason: "not-client-hello" };
    const handshakeLength = record.u24();
    if (handshakeLength !== record.remaining) {
      return { status: "invalid", reason: "fragmented-or-trailing-handshake" };
    }
    const hello = new Reader(record.bytes(handshakeLength));
    hello.skip(2); // legacy_version
    hello.skip(32); // random
    hello.skip(hello.u8()); // legacy_session_id
    hello.skip(hello.u16()); // cipher_suites
    hello.skip(hello.u8()); // legacy_compression_methods

    if (hello.remaining === 0) return { status: "ok", sni: undefined, ech: false };
    const extensionsLength = hello.u16();
    if (extensionsLength !== hello.remaining) {
      return { status: "invalid", reason: "bad-extensions-length" };
    }
    const extensions = new Reader(hello.bytes(extensionsLength));

    let sni: string | undefined;
    let ech = false;
    const seen = new Set<number>();
    while (extensions.remaining > 0) {
      const type = extensions.u16();
      const body = new Reader(extensions.bytes(extensions.u16()));
      if (seen.has(type)) return { status: "invalid", reason: "duplicate-extension" };
      seen.add(type);

      if (type === EXT_ECH || type === EXT_ESNI_LEGACY) {
        ech = true;
      } else if (type === EXT_SERVER_NAME) {
        const list = new Reader(body.bytes(body.u16()));
        if (body.remaining !== 0) return { status: "invalid", reason: "bad-sni-extension" };
        let hostNames = 0;
        while (list.remaining > 0) {
          const nameType = list.u8();
          const name = list.bytes(list.u16());
          if (nameType === 0x00) {
            hostNames++;
            sni = name.toString("latin1");
            if (!/^[\x21-\x7e]+$/.test(sni)) return { status: "invalid", reason: "bad-sni-chars" };
          }
        }
        if (hostNames !== 1) return { status: "invalid", reason: "bad-sni-count" };
      }
    }
    return { status: "ok", sni, ech };
  } catch {
    return { status: "invalid", reason: "malformed" };
  }
}
