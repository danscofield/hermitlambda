//! STS adapter behind `hermit_cvm::vend::Sts`. Errors map to fixed codes; service text, policy
//! contents and credentials never reach an error value or a log line (R-CVM-06, R-SEC-01).

use aws_sdk_sts::error::ProvideErrorMetadata;
use aws_sdk_sts::types::{PolicyDescriptorType, Tag};
use hermit_cvm::vend::{AssumeRoleRequest, AssumedCredentials, Sts, StsError};

use crate::clients::Bridge;

pub struct AwsSts {
    client: aws_sdk_sts::Client,
    bridge: Bridge,
}

impl AwsSts {
    pub fn new(client: aws_sdk_sts::Client, bridge: Bridge) -> Self {
        AwsSts { client, bridge }
    }
}

/// Maps an STS error code to a fixed [`StsError`].
pub fn classify(code: Option<&str>) -> StsError {
    match code {
        Some("AccessDenied") | Some("AccessDeniedException") => StsError::AccessDenied,
        Some("Throttling") | Some("ThrottlingException") | Some("RequestLimitExceeded") => {
            StsError::Throttled
        }
        _ => StsError::Other,
    }
}

impl Sts for AwsSts {
    fn assume_role(&self, req: &AssumeRoleRequest) -> Result<AssumedCredentials, StsError> {
        let mut call = self
            .client
            .assume_role()
            .role_arn(&req.role_arn)
            .role_session_name(&req.role_session_name)
            .policy(&req.policy)
            .duration_seconds(i32::try_from(req.duration_seconds).map_err(|_| StsError::Other)?);
        for arn in &req.policy_arns {
            call = call.policy_arns(PolicyDescriptorType::builder().arn(arn).build());
        }
        for (k, v) in &req.tags {
            let tag = Tag::builder()
                .key(k)
                .value(v)
                .build()
                .map_err(|_| StsError::Other)?;
            call = call.tags(tag);
        }
        let out = self
            .bridge
            .run(call.send())
            .map_err(|e| classify(e.code()))?;
        let c = out.credentials.ok_or(StsError::Other)?;
        let expires = u64::try_from(c.expiration.secs()).map_err(|_| StsError::Other)?;
        Ok(AssumedCredentials {
            access_key_id: c.access_key_id,
            secret_access_key: c.secret_access_key,
            session_token: c.session_token,
            expires_at_secs: expires,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_map_to_fixed_variants() {
        assert_eq!(classify(Some("AccessDenied")), StsError::AccessDenied);
        assert_eq!(classify(Some("Throttling")), StsError::Throttled);
        assert_eq!(classify(Some("MalformedPolicyDocument")), StsError::Other);
        assert_eq!(classify(None), StsError::Other);
    }
}
