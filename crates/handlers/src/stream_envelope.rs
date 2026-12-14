//! Envelope builder for stream delivery (`hermit_streamer::EnvelopeSource`). Same layout as the
//! dispatcher's envelope (R-DSP-02): `credentials` only when vended, `output` per
//! `output_access`. The dispatcher's builder is private to its crate, so the stream path builds
//! the same shape here from the same wire types and presigner. Envelopes hold secrets and are
//! never logged or formatted.
use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hermit_core::{
    Envelope, InputRef, OutputAccess, OutputTarget, PresignedPostTarget, PresignedPutTarget,
    Timestamp, SCHEMA_VERSION,
};
use hermit_cvm::presign::{
    build_claim, build_post, KeyScope, PostSpec, SigningSession, TargetContext,
};
use hermit_cvm::vend::Session;
use hermit_dispatcher::{ObjectLimits, OutputLayout, CLAIM_OBJECT};
use hermit_streamer::{EnvelopeError, EnvelopeSource, StreamConfig, StreamTask};

pub struct StreamEnvelopes {
    pub region: String,
    pub presign_validity_seconds: u64,
    /// Required when the task type's `output_access` is `Presigned`.
    pub output_layout: Option<OutputLayout>,
}

impl EnvelopeSource for StreamEnvelopes {
    fn build(
        &self,
        task: &StreamTask,
        config: &StreamConfig,
        session: Option<&Session>,
        now: Timestamp,
    ) -> Result<Vec<u8>, EnvelopeError> {
        let credentials = session.and_then(|s| s.credentials.clone());
        let prefix = format!("outputs/{}/{}/", task.task_type, task.task_id);
        let output = match config.vend.output_access {
            OutputAccess::None => OutputTarget::None,
            OutputAccess::Scoped => {
                if credentials.is_none() {
                    return Err(EnvelopeError);
                }
                OutputTarget::Scoped {
                    bucket: config.vend.output_bucket.clone().ok_or(EnvelopeError)?,
                    prefix,
                }
            }
            OutputAccess::Presigned => {
                let signer = session
                    .and_then(|s| s.presign.as_ref())
                    .ok_or(EnvelopeError)?;
                self.presigned(config, signer, &prefix, now)?
            }
        };
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION,
            task_id: task.task_id,
            task_type: task.task_type.clone(),
            input: InputRef::Inline {
                data_b64: STANDARD.encode(&task.input),
            },
            output,
            credentials,
        };
        serde_json::to_vec(&envelope).map_err(|_| EnvelopeError)
    }
}

impl StreamEnvelopes {
    fn presigned(
        &self,
        config: &StreamConfig,
        signer: &SigningSession,
        prefix: &str,
        now_ms: Timestamp,
    ) -> Result<OutputTarget, EnvelopeError> {
        let layout = self.output_layout.as_ref().ok_or(EnvelopeError)?;
        let ctx = TargetContext {
            bucket: config.vend.output_bucket.clone().ok_or(EnvelopeError)?,
            region: self.region.clone(),
            now: now_ms / 1000,
            validity_seconds: self.presign_validity_seconds,
        };
        let claim_url = build_claim(signer, &ctx, &format!("{prefix}{CLAIM_OBJECT}"))
            .map_err(|_| EnvelopeError)?
            .url;
        let claim = PresignedPutTarget {
            url: claim_url,
            headers: BTreeMap::from([("If-None-Match".to_owned(), "*".to_owned())]),
        };
        let specs: Vec<PostSpec> = match layout {
            OutputLayout::Keys(keys) => keys
                .iter()
                .filter(|(name, _)| name != CLAIM_OBJECT)
                .map(|(name, l)| post_spec(KeyScope::Exact(format!("{prefix}{name}")), l))
                .collect(),
            OutputLayout::Prefix(l) => vec![post_spec(KeyScope::Prefix(prefix.to_owned()), l)],
        };
        let mut objects = Vec::with_capacity(specs.len());
        for spec in &specs {
            let p = build_post(signer, &ctx, spec).map_err(|_| EnvelopeError)?;
            objects.push(PresignedPostTarget {
                url: p.url.clone(),
                fields: p.fields.clone(),
            });
        }
        Ok(OutputTarget::Presigned { claim, objects })
    }
}

fn post_spec(key: KeyScope, l: &ObjectLimits) -> PostSpec {
    PostSpec {
        key,
        min_bytes: l.min_bytes,
        max_bytes: l.max_bytes,
        content_type: l.content_type.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermit_core::{Credentials, Principal, TaskId, TaskTypeId};
    use hermit_cvm::vend::{HookRef, VendConfig};
    use hermit_streamer::{StreamLimits, DEFAULT_BUFFER_BYTES};

    fn config(output: OutputAccess) -> StreamConfig {
        StreamConfig {
            function: "arn:aws:lambda:us-east-1:111122223333:function:f".into(),
            vend: VendConfig {
                output_access: output,
                credentials: Credentials::None,
                base_role_arn: None,
                output_bucket: None,
                hook: HookRef::Builtin,
                scope_down_config: serde_json::Value::Null,
                pass_input: false,
                relax_task_id_scoping: false,
                base_role_max_session_seconds: 3600,
            },
            limits: StreamLimits {
                max_stream_bytes: 10,
                idle_timeout_seconds: 5,
                timeout_seconds: 30,
            },
            buffer_bytes: DEFAULT_BUFFER_BYTES,
        }
    }

    fn task(input: &[u8]) -> StreamTask {
        StreamTask {
            task_id: TaskId::new(),
            task_type: TaskTypeId::parse("live").unwrap(),
            owner: Principal::parse("arn:aws:iam::123456789012:role/caller").unwrap(),
            input_size: input.len() as u64,
            input_sha256: String::new(),
            input: input.to_vec(),
        }
    }

    fn envelopes() -> StreamEnvelopes {
        StreamEnvelopes {
            region: "us-east-1".into(),
            presign_validity_seconds: 600,
            output_layout: None,
        }
    }

    #[test]
    fn credential_less_task_has_inline_input_no_output_and_no_credentials() {
        let t = task(b"abc");
        let bytes = envelopes()
            .build(&t, &config(OutputAccess::None), None, 1_700_000_000_000)
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["task_id"], t.task_id.to_string());
        assert_eq!(v["input"]["kind"], "inline");
        assert_eq!(v["input"]["data_b64"], "YWJj");
        assert_eq!(v["output"]["kind"], "none");
        assert!(v.get("credentials").is_none());
    }

    #[test]
    fn output_without_a_session_fails_closed() {
        let t = task(b"");
        for o in [OutputAccess::Scoped, OutputAccess::Presigned] {
            assert!(envelopes().build(&t, &config(o), None, 0).is_err());
        }
    }
}
