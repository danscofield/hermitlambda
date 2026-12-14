//! Hook request builder (R-HOOK-04, R-SEC-02).

use crate::{HookRequest, HookTaskMetadata};
use hermit_core::SCHEMA_VERSION;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding.
pub(crate) fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Builds the request sent to a scope-down hook.
///
/// `input` is included (base64, unmodified) only when `pass_input` is true. Otherwise it is
/// never read, so caller input cannot reach the hook or IAM policy construction (R-SEC-02).
pub fn build_request(
    task: HookTaskMetadata,
    config: serde_json::Value,
    pass_input: bool,
    input: &[u8],
) -> HookRequest {
    HookRequest {
        api_version: SCHEMA_VERSION,
        task,
        config,
        input_b64: pass_input.then(|| base64_encode(input)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermit_core::{Delivery, TaskId, TaskTypeId};
    use proptest::prelude::*;
    use serde_json::json;

    fn meta() -> HookTaskMetadata {
        HookTaskMetadata {
            task_id: TaskId::new(),
            task_type: TaskTypeId::try_from("shot".to_owned()).unwrap(),
            owner: "arn:aws:iam::123456789012:role/r".into(),
            delivery: Delivery::S3,
            timeout_seconds: 60,
            input_size: 3,
            input_sha256: "00".repeat(32),
        }
    }

    #[test]
    fn base64_known_vectors() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
        ] {
            assert_eq!(base64_encode(i.as_bytes()), o);
        }
    }

    #[test]
    fn includes_input_only_when_pass_input() {
        let r = build_request(meta(), json!({"a":1}), true, b"foo");
        assert_eq!(r.input_b64.as_deref(), Some("Zm9v"));
        assert_eq!(r.config, json!({"a":1}));
        let r = build_request(meta(), json!({}), false, b"foo");
        assert!(r.input_b64.is_none());
        assert!(!serde_json::to_string(&r).unwrap().contains("input_b64"));
    }

    proptest! {
        // **Validates: Requirements R-HOOK-04, R-SEC-02**
        #[test]
        fn input_forwarded_iff_pass_input(input in proptest::collection::vec(any::<u8>(), 1..64), pass in any::<bool>()) {
            let r = build_request(meta(), json!({}), pass, &input);
            prop_assert_eq!(r.input_b64.is_some(), pass);
            if pass {
                prop_assert_eq!(r.input_b64.unwrap(), base64_encode(&input));
            }
        }
    }
}
