//! Lambda-invoke adapters: hook invoker, asynchronous tenant invoker, finalizer trigger.
//!
//! Payloads can hold secrets (envelopes) and responses can hold hook output, so none of these
//! adapters logs them and error values are fixed strings.

use std::time::Duration;

use aws_sdk_lambda::types::InvocationType;
use aws_sdk_lambda::Client;
use hermit_dispatcher::{InvokeError, TenantInvoker};
use hermit_finalization::status_updater::{FinalizerTrigger, MarkerAccepted, TriggerError};
use hermit_hooks::invoker::{HookLambda, LambdaError};

use crate::clients::Bridge;

/// Synchronous hook invocation with an enforced time bound (R-HOOK-09). The SDK default retries
/// are not relied on: the whole call is cut off at `timeout`.
pub struct LambdaHookInvoker {
    client: Client,
    bridge: Bridge,
}

impl LambdaHookInvoker {
    pub fn new(client: Client, bridge: Bridge) -> Self {
        LambdaHookInvoker { client, bridge }
    }
}

impl HookLambda for LambdaHookInvoker {
    fn invoke(
        &self,
        function: &str,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, LambdaError> {
        let call = self
            .client
            .invoke()
            .function_name(function)
            .invocation_type(InvocationType::RequestResponse)
            .payload(aws_smithy_types::Blob::new(payload))
            .send();
        let result = self
            .bridge
            .run(async { tokio::time::timeout(timeout, call).await });
        let out = match result {
            Err(_) => return Err(LambdaError::Timeout),
            Ok(Err(_)) => return Err(LambdaError::Failed("hook invoke failed".into())),
            Ok(Ok(out)) => out,
        };
        if out.status_code != 200 || out.function_error.is_some() {
            return Err(LambdaError::Failed("hook function error".into()));
        }
        Ok(out.payload.map(|b| b.into_inner()).unwrap_or_default())
    }
}

/// Asynchronous tenant invocation with `TenantId = task_id` (R-DSP-01, R-TEN-01). The function
/// may be a cross-account ARN. Zero retries are a function-level setting (R-TEN-03).
pub struct LambdaTenantInvoker {
    client: Client,
    bridge: Bridge,
}

impl LambdaTenantInvoker {
    pub fn new(client: Client, bridge: Bridge) -> Self {
        LambdaTenantInvoker { client, bridge }
    }
}

impl TenantInvoker for LambdaTenantInvoker {
    fn invoke_async(
        &self,
        function: &str,
        tenant_id: &str,
        payload: &[u8],
    ) -> Result<u16, InvokeError> {
        let call = self
            .client
            .invoke()
            .function_name(function)
            .tenant_id(tenant_id)
            .invocation_type(InvocationType::Event)
            .payload(aws_smithy_types::Blob::new(payload))
            .send();
        let out = self.bridge.run(call).map_err(|_| InvokeError)?;
        u16::try_from(out.status_code).map_err(|_| InvokeError)
    }
}

/// Starts the finalizer asynchronously for an accepted marker. The payload names the task and
/// carries the validated marker (status and fixed error code only).
pub struct LambdaFinalizerTrigger {
    client: Client,
    bridge: Bridge,
    function: String,
}

impl LambdaFinalizerTrigger {
    pub fn new(client: Client, bridge: Bridge, function: impl Into<String>) -> Self {
        LambdaFinalizerTrigger {
            client,
            bridge,
            function: function.into(),
        }
    }
}

/// Payload sent to the finalizer function.
pub fn finalizer_payload(accepted: &MarkerAccepted) -> Result<Vec<u8>, TriggerError> {
    serde_json::to_vec(&serde_json::json!({
        "task_id": accepted.task_id,
        "task_type": accepted.task_type,
        "marker": accepted.marker,
    }))
    .map_err(|_| TriggerError("could not encode finalizer payload".into()))
}

impl FinalizerTrigger for LambdaFinalizerTrigger {
    fn trigger(&self, accepted: &MarkerAccepted) -> Result<(), TriggerError> {
        let payload = finalizer_payload(accepted)?;
        let call = self
            .client
            .invoke()
            .function_name(&self.function)
            .invocation_type(InvocationType::Event)
            .payload(aws_smithy_types::Blob::new(payload))
            .send();
        let out = self
            .bridge
            .run(call)
            .map_err(|_| TriggerError("finalizer invoke failed".into()))?;
        if out.status_code == 202 {
            Ok(())
        } else {
            Err(TriggerError("finalizer invoke not accepted".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermit_core::{MarkerStatus, StatusMarker, TaskId, TaskTypeId};

    #[test]
    fn finalizer_payload_has_ids_and_marker_only() {
        let id = TaskId::new();
        let a = MarkerAccepted {
            task_id: id,
            task_type: TaskTypeId::parse("screenshot").unwrap(),
            marker: StatusMarker {
                status: MarkerStatus::Ok,
                error_code: None,
            },
        };
        let v: serde_json::Value = serde_json::from_slice(&finalizer_payload(&a).unwrap()).unwrap();
        assert_eq!(v["task_id"], id.to_string());
        assert_eq!(v["task_type"], "screenshot");
        assert_eq!(v["marker"]["status"], "ok");
        assert_eq!(v.as_object().unwrap().len(), 3);
    }
}
