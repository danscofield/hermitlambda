//! Synchronous finalizer call for the streamer (R-STR-05, R-DSP-08), behind
//! `hermit_streamer::StreamFinalizer`.
//!
//! The streamer role can only invoke the finalizer function; the copy to the locked results
//! prefix runs there. The request is the same payload the status updater sends
//! ([`crate::invoke::finalizer_payload`]), with a marker built from the stream outcome. The
//! finalizer decides from the registry whether to copy, so `copy_results` is not sent. After the
//! call returns, the terminal state is read back from the task table, so the streamer acts on
//! what the finalizer actually wrote and no reply format is needed.
use std::time::Duration;

use aws_sdk_lambda::types::InvocationType;
use aws_sdk_lambda::Client;
use hermit_core::{
    ErrorCode, MarkerStatus, StatusMarker, TaskId, TaskState, TaskTypeId, Timestamp,
};
use hermit_finalization::finalizer::{FinalizeError, Finalized, Outcome};
use hermit_finalization::status_updater::MarkerAccepted;
use hermit_store::{StoreError, TableError, TaskStore, TaskTable};
use hermit_streamer::StreamFinalizer;

use crate::clients::Bridge;
use crate::invoke::finalizer_payload;

/// Upper bound on one finalizer call (copy of bounded results).
const FINALIZER_CALL_LIMIT: Duration = Duration::from_secs(120);

pub struct LambdaStreamFinalizer<T: TaskTable> {
    client: Client,
    bridge: Bridge,
    function: String,
    task_type: TaskTypeId,
    store: TaskStore<T>,
}

impl<T: TaskTable> LambdaStreamFinalizer<T> {
    pub fn new(
        client: Client,
        bridge: Bridge,
        function: impl Into<String>,
        task_type: TaskTypeId,
        store: TaskStore<T>,
    ) -> Self {
        LambdaStreamFinalizer {
            client,
            bridge,
            function: function.into(),
            task_type,
            store,
        }
    }
}

fn dependency_failed() -> FinalizeError {
    FinalizeError::Store(StoreError::Table(TableError(
        "finalizer invoke failed".into(),
    )))
}

/// Marker that stands for a stream outcome.
pub fn outcome_marker(outcome: &Outcome) -> StatusMarker {
    match outcome {
        Outcome::Ok => StatusMarker {
            status: MarkerStatus::Ok,
            error_code: None,
        },
        Outcome::Error(code) => StatusMarker {
            status: MarkerStatus::Error,
            error_code: code.clone(),
        },
    }
}

/// Maps the state the finalizer left behind to what the streamer reports.
pub fn finalized_from_state(
    state: Option<TaskState>,
    code: Option<ErrorCode>,
) -> Option<Finalized> {
    match state? {
        TaskState::Succeeded => Some(Finalized::Succeeded),
        TaskState::Failed => Some(Finalized::Failed(code.unwrap_or(ErrorCode::Internal))),
        // Another path ended the task first (sweeper, disconnect): nothing changed here.
        TaskState::TimedOut | TaskState::ClientDisconnected | TaskState::Unknown => {
            Some(Finalized::Skipped)
        }
        // The finalizer returned without ending the task.
        TaskState::Pending | TaskState::Running => None,
    }
}

impl<T: TaskTable> StreamFinalizer for LambdaStreamFinalizer<T> {
    fn finalize(
        &self,
        task_id: &TaskId,
        outcome: Outcome,
        _copy_results: bool,
        now: Timestamp,
    ) -> Result<Finalized, FinalizeError> {
        let payload = finalizer_payload(&MarkerAccepted {
            task_id: *task_id,
            task_type: self.task_type.clone(),
            marker: outcome_marker(&outcome),
        })
        .map_err(|_| dependency_failed())?;
        let call = self
            .client
            .invoke()
            .function_name(&self.function)
            .invocation_type(InvocationType::RequestResponse)
            .payload(aws_smithy_types::Blob::new(payload))
            .send();
        let out = self
            .bridge
            .run(async { tokio::time::timeout(FINALIZER_CALL_LIMIT, call).await })
            .map_err(|_| dependency_failed())?
            .map_err(|_| dependency_failed())?;
        if out.status_code != 200 || out.function_error.is_some() {
            return Err(dependency_failed());
        }
        let rec = self
            .store
            .get(task_id, now)
            .map_err(FinalizeError::Store)?
            .ok_or(FinalizeError::NotFound)?;
        finalized_from_state(rec.state(), rec.error_code).ok_or_else(dependency_failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers_follow_the_stream_outcome() {
        assert_eq!(outcome_marker(&Outcome::Ok).status, MarkerStatus::Ok);
        let m = outcome_marker(&Outcome::Error(Some(ErrorCode::Timeout)));
        assert_eq!(m.status, MarkerStatus::Error);
        assert_eq!(m.error_code, Some(ErrorCode::Timeout));
        assert!(m.is_consistent());
    }

    #[test]
    fn terminal_states_map_to_finalized_and_running_is_an_error() {
        assert_eq!(
            finalized_from_state(Some(TaskState::Succeeded), None),
            Some(Finalized::Succeeded)
        );
        assert_eq!(
            finalized_from_state(Some(TaskState::Failed), None),
            Some(Finalized::Failed(ErrorCode::Internal))
        );
        assert_eq!(
            finalized_from_state(Some(TaskState::Failed), Some(ErrorCode::OutputTooLarge)),
            Some(Finalized::Failed(ErrorCode::OutputTooLarge))
        );
        assert_eq!(
            finalized_from_state(Some(TaskState::TimedOut), None),
            Some(Finalized::Skipped)
        );
        assert_eq!(finalized_from_state(Some(TaskState::Running), None), None);
        assert_eq!(finalized_from_state(None, None), None);
    }
}
