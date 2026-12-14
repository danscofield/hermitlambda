//! S3 adapters: the finalizer's [`ObjectStore`] and the status updater's [`ObjectReader`].
//! Both run under the role of the function that builds them (R-OUT-11); error text is limited
//! to the S3 error code.

use aws_sdk_s3::error::ProvideErrorMetadata;
use aws_sdk_s3::Client;
use hermit_finalization::finalizer::{Listing, ObjectMeta, ObjectStore, ObjectStoreError};
use hermit_finalization::status_updater::{ObjectReader, ReadError};
use hermit_finalization::sweeper::{PrefixLimits, PrefixSizer, PrefixUsage, SweepDependencyError};

use crate::clients::Bridge;

pub struct S3ObjectStore {
    client: Client,
    bucket: String,
    bridge: Bridge,
}

impl S3ObjectStore {
    pub fn new(client: Client, bucket: impl Into<String>, bridge: Bridge) -> Self {
        S3ObjectStore {
            client,
            bucket: bucket.into(),
            bridge,
        }
    }
}

fn store_err<E: ProvideErrorMetadata + std::error::Error + 'static, R>(
    e: aws_sdk_s3::error::SdkError<E, R>,
) -> ObjectStoreError {
    ObjectStoreError(format!("s3 error: {}", e.code().unwrap_or("unclassified")))
}

/// Percent-encodes a key for the `x-amz-copy-source` header (slashes kept).
pub fn encode_copy_source(bucket: &str, key: &str) -> String {
    let mut out = String::with_capacity(bucket.len() + key.len() + 8);
    out.push_str(bucket);
    out.push('/');
    for b in key.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl ObjectStore for S3ObjectStore {
    fn list(&self, prefix: &str, limit: usize) -> Result<Listing, ObjectStoreError> {
        let mut objects = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let call = self
                .client
                .list_objects_v2()
                .bucket(&self.bucket)
                .prefix(prefix)
                .set_continuation_token(token.take())
                .send();
            let page = self.bridge.run(call).map_err(store_err)?;
            for o in page.contents() {
                if objects.len() == limit {
                    return Ok(Listing {
                        objects,
                        truncated: true,
                    });
                }
                let (Some(key), Some(etag)) = (o.key(), o.e_tag()) else {
                    return Err(ObjectStoreError("incomplete listing entry".into()));
                };
                objects.push(ObjectMeta {
                    key: key.to_owned(),
                    size: u64::try_from(o.size().unwrap_or(0)).unwrap_or(0),
                    etag: etag.to_owned(),
                });
            }
            match page.next_continuation_token() {
                Some(t) if page.is_truncated() == Some(true) => token = Some(t.to_owned()),
                _ => {
                    return Ok(Listing {
                        objects,
                        truncated: false,
                    })
                }
            }
        }
    }

    fn copy(
        &self,
        src_key: &str,
        dst_key: &str,
        expected_etag: &str,
    ) -> Result<(), ObjectStoreError> {
        let call = self
            .client
            .copy_object()
            .bucket(&self.bucket)
            .key(dst_key)
            .copy_source(encode_copy_source(&self.bucket, src_key))
            .copy_source_if_match(expected_etag)
            .send();
        self.bridge.run(call).map(|_| ()).map_err(store_err)
    }
}

pub struct S3ObjectReader {
    client: Client,
    bucket: String,
    bridge: Bridge,
}

impl S3ObjectReader {
    pub fn new(client: Client, bucket: impl Into<String>, bridge: Bridge) -> Self {
        S3ObjectReader {
            client,
            bucket: bucket.into(),
            bridge,
        }
    }
}

impl ObjectReader for S3ObjectReader {
    fn read(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>, ReadError> {
        // Range is inclusive: bytes=0-max reads at most max_bytes + 1 bytes.
        let call = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .range(format!("bytes=0-{max_bytes}"))
            .send();
        let out = match self.bridge.run(call) {
            Ok(o) => o,
            Err(e) => {
                return match e.code() {
                    Some("NoSuchKey") => Err(ReadError::NotFound),
                    Some("InvalidRange") => Ok(Vec::new()), // zero-byte object
                    c => Err(ReadError::Other(format!(
                        "s3 error: {}",
                        c.unwrap_or("unclassified")
                    ))),
                };
            }
        };
        let bytes = self
            .bridge
            .run(out.body.collect())
            .map_err(|_| ReadError::Other("s3 body read failed".into()))?;
        Ok(bytes.into_bytes().to_vec())
    }
}

/// Measures an output prefix for the sweeper's R-OUT-02 detection. Listing stops as soon as the
/// usage passes `limits`, so one oversized prefix cannot make a pass unbounded.
pub struct S3PrefixSizer {
    client: Client,
    bucket: String,
    bridge: Bridge,
    limits: PrefixLimits,
}

impl S3PrefixSizer {
    pub fn new(
        client: Client,
        bucket: impl Into<String>,
        bridge: Bridge,
        limits: PrefixLimits,
    ) -> Self {
        S3PrefixSizer {
            client,
            bucket: bucket.into(),
            bridge,
            limits,
        }
    }
}

impl PrefixSizer for S3PrefixSizer {
    fn usage(&self, prefix: &str) -> Result<PrefixUsage, SweepDependencyError> {
        let mut usage = PrefixUsage {
            objects: 0,
            bytes: 0,
        };
        let mut token: Option<String> = None;
        loop {
            let call = self
                .client
                .list_objects_v2()
                .bucket(&self.bucket)
                .prefix(prefix)
                .set_continuation_token(token.take())
                .send();
            let page = self.bridge.run(call).map_err(|e| {
                SweepDependencyError(format!("s3 error: {}", e.code().unwrap_or("unclassified")))
            })?;
            for o in page.contents() {
                usage.objects += 1;
                usage.bytes = usage
                    .bytes
                    .saturating_add(u64::try_from(o.size().unwrap_or(0)).unwrap_or(0));
            }
            if usage.objects > self.limits.max_objects || usage.bytes > self.limits.max_total_bytes
            {
                return Ok(usage);
            }
            match page.next_continuation_token() {
                Some(t) if page.is_truncated() == Some(true) => token = Some(t.to_owned()),
                _ => return Ok(usage),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_source_is_percent_encoded_with_slashes_kept() {
        assert_eq!(
            encode_copy_source("b", "outputs/t/id/a b+c.png"),
            "b/outputs/t/id/a%20b%2Bc.png"
        );
        assert_eq!(encode_copy_source("b", "é"), "b/%C3%A9");
    }
}
