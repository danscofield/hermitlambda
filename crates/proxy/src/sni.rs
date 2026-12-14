//! Minimal TLS ClientHello parser (R-PRX-05, R-NFR-06).
//!
//! Port of `examples/screenshot-tenant/proxy/src/sni.ts`. Extracts the SNI host name and detects
//! Encrypted Client Hello (ECH) or legacy ESNI. It never decrypts anything, never allocates more
//! than the bounded record, and never panics on arbitrary input.

use std::collections::HashSet;

/// TLS plaintext record limit.
pub const MAX_RECORD: usize = 16384;
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_ECH: u16 = 0xfe0d;
const EXT_ESNI_LEGACY: u16 = 0xffce;

/// Result of parsing the first bytes of a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientHelloResult {
    /// The whole first record has not been buffered yet.
    NeedMore,
    /// The data cannot be a acceptable ClientHello; the reason is a stable short string.
    Invalid(&'static str),
    /// Parsed successfully.
    Ok {
        /// Server name from the SNI extension, `None` when the extension is absent.
        sni: Option<String>,
        /// True if an ECH or legacy ESNI extension is present.
        ech: bool,
    },
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.buf.len()
    }
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.buf.len() < n {
            return None;
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.bytes(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.bytes(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u24(&mut self) -> Option<usize> {
        self.bytes(3)
            .map(|b| (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2]))
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        self.bytes(n).map(|_| ())
    }
    /// Reads a sub-reader prefixed by a u16 length.
    fn sub16(&mut self) -> Option<Reader<'a>> {
        let n = usize::from(self.u16()?);
        self.bytes(n).map(|buf| Reader { buf })
    }
}

/// Parses the first TLS record of a connection. Returns `NeedMore` until the whole record has
/// been buffered. A ClientHello split across several TLS records is rejected as invalid.
pub fn parse_client_hello(data: &[u8]) -> ClientHelloResult {
    use ClientHelloResult::{Invalid, NeedMore};
    if data.len() < 5 {
        return NeedMore;
    }
    if data[0] != 0x16 {
        return Invalid("not-handshake-record");
    }
    if data[1] != 0x03 {
        return Invalid("bad-record-version");
    }
    let record_length = usize::from(u16::from_be_bytes([data[3], data[4]]));
    if record_length == 0 || record_length > MAX_RECORD {
        return Invalid("bad-record-length");
    }
    let Some(body) = data.get(5..5 + record_length) else {
        return NeedMore;
    };
    parse_record(body).unwrap_or(Invalid("malformed"))
}

fn parse_record(body: &[u8]) -> Option<ClientHelloResult> {
    use ClientHelloResult::Invalid;
    let mut record = Reader { buf: body };
    if record.u8()? != 0x01 {
        return Some(Invalid("not-client-hello"));
    }
    let handshake_length = record.u24()?;
    if handshake_length != record.remaining() {
        return Some(Invalid("fragmented-or-trailing-handshake"));
    }
    let mut hello = Reader {
        buf: record.bytes(handshake_length)?,
    };
    hello.skip(2)?; // legacy_version
    hello.skip(32)?; // random
    let n = usize::from(hello.u8()?);
    hello.skip(n)?; // legacy_session_id
    let n = usize::from(hello.u16()?);
    hello.skip(n)?; // cipher_suites
    let n = usize::from(hello.u8()?);
    hello.skip(n)?; // legacy_compression_methods

    if hello.remaining() == 0 {
        return Some(ClientHelloResult::Ok {
            sni: None,
            ech: false,
        });
    }
    let extensions_length = usize::from(hello.u16()?);
    if extensions_length != hello.remaining() {
        return Some(Invalid("bad-extensions-length"));
    }
    let mut extensions = Reader {
        buf: hello.bytes(extensions_length)?,
    };

    let mut sni: Option<String> = None;
    let mut ech = false;
    let mut seen = HashSet::new();
    while extensions.remaining() > 0 {
        let ty = extensions.u16()?;
        let mut ext = extensions.sub16()?;
        if !seen.insert(ty) {
            return Some(Invalid("duplicate-extension"));
        }
        if ty == EXT_ECH || ty == EXT_ESNI_LEGACY {
            ech = true;
        } else if ty == EXT_SERVER_NAME {
            let mut list = ext.sub16()?;
            if ext.remaining() != 0 {
                return Some(Invalid("bad-sni-extension"));
            }
            let mut host_names = 0usize;
            while list.remaining() > 0 {
                let name_type = list.u8()?;
                let n = usize::from(list.u16()?);
                let name = list.bytes(n)?;
                if name_type == 0x00 {
                    host_names += 1;
                    if name.is_empty() || !name.iter().all(|b| (0x21..=0x7e).contains(b)) {
                        return Some(Invalid("bad-sni-chars"));
                    }
                    sni = Some(name.iter().map(|&b| char::from(b)).collect());
                }
            }
            if host_names != 1 {
                return Some(Invalid("bad-sni-count"));
            }
        }
    }
    Some(ClientHelloResult::Ok { sni, ech })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn ext(ty: u16, body: &[u8]) -> Vec<u8> {
        let mut v = ty.to_be_bytes().to_vec();
        v.extend((body.len() as u16).to_be_bytes());
        v.extend(body);
        v
    }

    fn sni_ext(name: &[u8]) -> Vec<u8> {
        let mut entry = vec![0u8];
        entry.extend((name.len() as u16).to_be_bytes());
        entry.extend(name);
        let mut body = (entry.len() as u16).to_be_bytes().to_vec();
        body.extend(entry);
        ext(0, &body)
    }

    fn hello(exts: Option<Vec<u8>>) -> Vec<u8> {
        let mut h = vec![3, 3];
        h.extend([0u8; 32]);
        h.push(0); // session id
        h.extend([0, 2, 0x13, 0x01]);
        h.extend([1, 0]);
        if let Some(e) = exts {
            h.extend((e.len() as u16).to_be_bytes());
            h.extend(e);
        }
        let mut hs = vec![1u8];
        hs.extend(&(h.len() as u32).to_be_bytes()[1..]);
        hs.extend(h);
        let mut rec = vec![0x16, 3, 1];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    #[test]
    fn extracts_sni() {
        let d = hello(Some(sni_ext(b"example.com")));
        assert_eq!(
            parse_client_hello(&d),
            ClientHelloResult::Ok {
                sni: Some("example.com".into()),
                ech: false
            }
        );
    }

    #[test]
    fn missing_sni_is_ok_none() {
        assert_eq!(
            parse_client_hello(&hello(None)),
            ClientHelloResult::Ok {
                sni: None,
                ech: false
            }
        );
    }

    #[test]
    fn detects_ech_and_esni() {
        for ty in [EXT_ECH, EXT_ESNI_LEGACY] {
            let mut e = sni_ext(b"a.example.com");
            e.extend(ext(ty, &[1, 2, 3]));
            assert_eq!(
                parse_client_hello(&hello(Some(e))),
                ClientHelloResult::Ok {
                    sni: Some("a.example.com".into()),
                    ech: true
                }
            );
        }
    }

    #[test]
    fn rejects_duplicate_and_bad_names() {
        let mut e = sni_ext(b"a.com");
        e.extend(sni_ext(b"b.com"));
        assert_eq!(
            parse_client_hello(&hello(Some(e))),
            ClientHelloResult::Invalid("duplicate-extension")
        );
        assert_eq!(
            parse_client_hello(&hello(Some(sni_ext(b"a b")))),
            ClientHelloResult::Invalid("bad-sni-chars")
        );
        assert_eq!(
            parse_client_hello(&hello(Some(sni_ext(b"")))),
            ClientHelloResult::Invalid("bad-sni-chars")
        );
    }

    #[test]
    fn framing_errors() {
        assert_eq!(parse_client_hello(&[0x16, 3]), ClientHelloResult::NeedMore);
        assert_eq!(
            parse_client_hello(&[0x17, 3, 1, 0, 1, 0]),
            ClientHelloResult::Invalid("not-handshake-record")
        );
        assert_eq!(
            parse_client_hello(&[0x16, 3, 1, 0x7f, 0xff, 0]),
            ClientHelloResult::Invalid("bad-record-length")
        );
        let d = hello(Some(sni_ext(b"a.com")));
        assert_eq!(
            parse_client_hello(&d[..d.len() - 1]),
            ClientHelloResult::NeedMore
        );
        let mut t = d.clone();
        t.extend([0u8; 4]); // bytes after the record are ignored
        assert!(matches!(
            parse_client_hello(&t),
            ClientHelloResult::Ok { .. }
        ));
    }

    proptest! {
        /// Arbitrary bytes never panic.
        #[test]
        fn never_panics(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = parse_client_hello(&data);
        }

        /// Any prefix of a valid hello is NeedMore; the whole parses to the same SNI.
        #[test]
        fn roundtrip_and_prefixes(name in "[a-z0-9]{1,20}(\\.[a-z0-9]{1,20}){0,3}", ech in any::<bool>()) {
            let mut e = sni_ext(name.as_bytes());
            if ech { e.extend(ext(EXT_ECH, &[0])); }
            let d = hello(Some(e));
            prop_assert_eq!(
                parse_client_hello(&d),
                ClientHelloResult::Ok { sni: Some(name), ech }
            );
            for cut in 0..d.len() {
                prop_assert_eq!(parse_client_hello(&d[..cut]), ClientHelloResult::NeedMore);
            }
        }
    }
}
