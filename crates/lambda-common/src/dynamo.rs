//! DynamoDB-backed [`TaskTable`]. Sends exactly the conditions in `hermit_store::expr`.
//!
//! Layout: one item per task, partition key `task_id` (string). The `TaskRecord` fields are
//! top-level attributes, next to `state_rank`, `retired` and the TTL attribute `expires_at`, so
//! the condition expressions in `hermit_store::expr` apply verbatim. Absent options
//! (`hook_audit`, `error_code`) are omitted, never stored as NULL, because
//! `attribute_not_exists(hook_audit)` must hold until the audit is written.

use std::collections::HashMap;

use aws_sdk_dynamodb::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_dynamodb::types::AttributeValue;
use aws_sdk_dynamodb::Client;
use hermit_core::{HookAudit, StateEntry, TaskId, TaskRecord, TaskState, Timestamp};
use hermit_finalization::sweeper::{
    CauseHint, OutputKind, RunningTask, RunningTaskSource, SweepDependencyError,
};
use hermit_store::expr::{AUDIT_CONDITION, CREATE_CONDITION, TRANSITION_CONDITION};
use hermit_store::{state_rank, Item, TableError, TaskTable, TransitionWrite, WriteResult};

use crate::clients::Bridge;

const ATTR_TASK_ID: &str = "task_id";
const ATTR_RANK: &str = "state_rank";
const ATTR_RETIRED: &str = "retired";
const ATTR_EXPIRES: &str = "expires_at";
const ATTR_STATUS: &str = "status";
const ATTR_DEADLINE: &str = "deadline";
const TERMINAL_RANK: u8 = 2;
const STATUS_INDEX: &str = "status-index";

/// Name of a state as stored in the `status` attribute (the `status-index` partition key).
fn status_name(s: TaskState) -> String {
    serde_json::to_value(s)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

pub struct DynamoTaskTable {
    client: Client,
    table: String,
    bridge: Bridge,
}

impl DynamoTaskTable {
    pub fn new(client: Client, table: impl Into<String>, bridge: Bridge) -> Self {
        DynamoTaskTable {
            client,
            table: table.into(),
            bridge,
        }
    }

    fn key(id: &TaskId) -> HashMap<String, AttributeValue> {
        HashMap::from([(ATTR_TASK_ID.to_owned(), AttributeValue::S(id.to_string()))])
    }
}

/// Error text carries only the service error code, never request or response content.
fn table_err<E: ProvideErrorMetadata + std::error::Error + 'static, R>(
    e: SdkError<E, R>,
) -> TableError {
    TableError(format!(
        "dynamodb error: {}",
        e.code().unwrap_or("unclassified")
    ))
}

fn is_condition_failed<E: ProvideErrorMetadata, R>(e: &SdkError<E, R>) -> bool {
    e.code() == Some("ConditionalCheckFailedException")
}

fn n(v: impl ToString) -> AttributeValue {
    AttributeValue::N(v.to_string())
}

fn encode(item: &Item) -> Result<HashMap<String, AttributeValue>, TableError> {
    let mut m: HashMap<String, AttributeValue> = serde_dynamo::to_item(&item.record)
        .map_err(|_| TableError("could not encode task record".into()))?;
    m.retain(|_, v| !matches!(v, AttributeValue::Null(_)));
    m.insert(ATTR_RANK.into(), n(item.state_rank));
    m.insert(ATTR_RETIRED.into(), AttributeValue::Bool(item.retired));
    m.insert(ATTR_EXPIRES.into(), n(item.expires_at));
    // Index attributes: the current state and the time it was entered (`status-index`).
    if let Some(last) = item.record.state_history.last() {
        m.insert(
            ATTR_STATUS.into(),
            AttributeValue::S(status_name(last.state)),
        );
        m.insert(ATTR_DEADLINE.into(), n(last.at));
    }
    Ok(m)
}

fn decode(mut m: HashMap<String, AttributeValue>) -> Result<Item, TableError> {
    let bad = || TableError("could not decode task item".into());
    let num = |v: Option<AttributeValue>| -> Result<u64, TableError> {
        match v {
            Some(AttributeValue::N(s)) => s.parse().map_err(|_| bad()),
            _ => Err(bad()),
        }
    };
    let rank = num(m.remove(ATTR_RANK))?;
    let expires_at = num(m.remove(ATTR_EXPIRES))?;
    let retired = match m.remove(ATTR_RETIRED) {
        Some(AttributeValue::Bool(b)) => b,
        _ => return Err(bad()),
    };
    m.remove(ATTR_STATUS);
    m.remove(ATTR_DEADLINE);
    let record: TaskRecord = serde_dynamo::from_item(m).map_err(|_| bad())?;
    Ok(Item {
        record,
        state_rank: u8::try_from(rank).map_err(|_| bad())?,
        retired,
        expires_at,
    })
}

impl TaskTable for DynamoTaskTable {
    fn put_new(&self, item: Item) -> Result<WriteResult, TableError> {
        let attrs = encode(&item)?;
        let call = self
            .client
            .put_item()
            .table_name(&self.table)
            .set_item(Some(attrs))
            .condition_expression(CREATE_CONDITION)
            .send();
        match self.bridge.run(call) {
            Ok(_) => Ok(WriteResult::Applied),
            Err(e) if is_condition_failed(&e) => Ok(WriteResult::ConditionFailed),
            Err(e) => Err(table_err(e)),
        }
    }

    fn get(&self, id: &TaskId) -> Result<Option<Item>, TableError> {
        let call = self
            .client
            .get_item()
            .table_name(&self.table)
            .set_key(Some(Self::key(id)))
            .consistent_read(true)
            .send();
        let out = self.bridge.run(call).map_err(table_err)?;
        out.item.map(decode).transpose()
    }

    fn transition(&self, id: &TaskId, w: &TransitionWrite) -> Result<WriteResult, TableError> {
        let enc = || TableError("could not encode transition".into());
        let entry = StateEntry {
            state: w.to,
            at: w.at,
        };
        let entry: AttributeValue =
            serde_dynamo::to_attribute_value(vec![entry]).map_err(|_| enc())?;
        let mut expr = format!(
            "SET {ATTR_RANK} = :to_rank, {ATTR_RETIRED} = :retired, \
             #status = :status, #deadline = :at, \
             state_history = list_append(state_history, :entry)"
        );
        let mut req = self
            .client
            .update_item()
            .table_name(&self.table)
            .set_key(Some(Self::key(id)))
            .condition_expression(TRANSITION_CONDITION)
            .expression_attribute_names("#status", ATTR_STATUS)
            .expression_attribute_names("#deadline", ATTR_DEADLINE)
            .expression_attribute_values(":status", AttributeValue::S(status_name(w.to)))
            .expression_attribute_values(":at", n(w.at))
            .expression_attribute_values(":to_rank", n(state_rank(w.to)))
            .expression_attribute_values(":retired", AttributeValue::Bool(w.to.is_terminal()))
            .expression_attribute_values(":entry", entry);
        if let Some(code) = &w.error_code {
            let code: AttributeValue = serde_dynamo::to_attribute_value(code).map_err(|_| enc())?;
            expr.push_str(", error_code = :error_code");
            req = req.expression_attribute_values(":error_code", code);
        }
        match self.bridge.run(req.update_expression(expr).send()) {
            Ok(_) => Ok(WriteResult::Applied),
            Err(e) if is_condition_failed(&e) => Ok(WriteResult::ConditionFailed),
            Err(e) => Err(table_err(e)),
        }
    }

    fn set_hook_audit(&self, id: &TaskId, audit: &HookAudit) -> Result<WriteResult, TableError> {
        let audit: AttributeValue = serde_dynamo::to_attribute_value(audit)
            .map_err(|_| TableError("could not encode hook audit".into()))?;
        let call = self
            .client
            .update_item()
            .table_name(&self.table)
            .set_key(Some(Self::key(id)))
            .update_expression("SET hook_audit = :audit")
            .condition_expression(AUDIT_CONDITION)
            .expression_attribute_values(":audit", audit)
            .expression_attribute_values(":terminal_rank", n(TERMINAL_RANK))
            .send();
        match self.bridge.run(call) {
            Ok(_) => Ok(WriteResult::Applied),
            Err(e) if is_condition_failed(&e) => Ok(WriteResult::ConditionFailed),
            Err(e) => Err(table_err(e)),
        }
    }
}

/// Per-task-type facts the sweeper needs from the registry: `(timeout_seconds, output kind)`.
pub type TaskTypeLimits = (u32, OutputKind);

/// Fallback when a running task's type is no longer in the registry: the Lambda maximum, with an
/// unclear cause so the sweeper ends it `UNKNOWN` (R-DSP-06).
pub const FALLBACK_TIMEOUT_SECONDS: u32 = 900;

/// Lists `RUNNING` tasks from the `status-index` (partition key `status`). Task types are
/// resolved through `resolve`, which returns `None` for a type not in the registry.
pub struct DynamoRunningTasks<F> {
    client: Client,
    table: String,
    bridge: Bridge,
    resolve: F,
}

impl<F> DynamoRunningTasks<F>
where
    F: Fn(&str) -> Option<TaskTypeLimits> + Send + Sync,
{
    pub fn new(client: Client, table: impl Into<String>, bridge: Bridge, resolve: F) -> Self {
        DynamoRunningTasks {
            client,
            table: table.into(),
            bridge,
            resolve,
        }
    }
}

/// Builds the sweeper's view of a stored `RUNNING` task; `None` if it is not `RUNNING`.
pub fn running_task_from_record(
    record: &TaskRecord,
    resolve: &dyn Fn(&str) -> Option<TaskTypeLimits>,
) -> Option<RunningTask> {
    let since: Timestamp = record
        .state_history
        .iter()
        .rev()
        .find(|e| e.state == TaskState::Running)
        .map(|e| e.at)?;
    if record.state() != Some(TaskState::Running) {
        return None;
    }
    let (timeout_seconds, output, cause) = match resolve(record.task_type.as_str()) {
        Some((t, o)) => (t, o, CauseHint::TimedOut),
        None => (
            FALLBACK_TIMEOUT_SECONDS,
            OutputKind::None,
            CauseHint::Unclear,
        ),
    };
    Some(RunningTask {
        task_id: record.task_id,
        task_type: record.task_type.clone(),
        running_since: since,
        timeout_seconds,
        output,
        cause,
    })
}

impl<F> RunningTaskSource for DynamoRunningTasks<F>
where
    F: Fn(&str) -> Option<TaskTypeLimits> + Send + Sync,
{
    fn list_running(&self) -> Result<Vec<RunningTask>, SweepDependencyError> {
        let fail = |m: &str| SweepDependencyError(m.to_owned());
        let mut out = Vec::new();
        let mut start: Option<HashMap<String, AttributeValue>> = None;
        loop {
            let call = self
                .client
                .query()
                .table_name(&self.table)
                .index_name(STATUS_INDEX)
                .key_condition_expression("#status = :status")
                .expression_attribute_names("#status", ATTR_STATUS)
                .expression_attribute_values(
                    ":status",
                    AttributeValue::S(status_name(TaskState::Running)),
                )
                .set_exclusive_start_key(start.take())
                .send();
            let page = self.bridge.run(call).map_err(|e| {
                SweepDependencyError(format!(
                    "dynamodb error: {}",
                    e.code().unwrap_or("unclassified")
                ))
            })?;
            for item in page.items() {
                // The index is eventually consistent; the transition write is conditional, so a
                // stale entry only produces a no-op.
                let record = decode(item.clone())
                    .map_err(|_| fail("could not decode task item"))?
                    .record;
                if let Some(t) = running_task_from_record(&record, &self.resolve) {
                    out.push(t);
                }
            }
            match page.last_evaluated_key() {
                Some(k) if !k.is_empty() => start = Some(k.clone()),
                _ => return Ok(out),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermit_core::{Principal, TaskState, TaskTypeId};

    fn item() -> Item {
        Item {
            record: TaskRecord {
                task_id: TaskId::new(),
                task_type: TaskTypeId::parse("screenshot").unwrap(),
                owner: Principal::parse("arn:aws:iam::123456789012:role/caller").unwrap(),
                state_history: vec![StateEntry {
                    state: TaskState::Pending,
                    at: 1_700_000_000_000,
                }],
                hook_audit: None,
                error_code: None,
            },
            state_rank: 0,
            retired: false,
            expires_at: 1_700_086_400,
        }
    }

    #[test]
    fn item_round_trips_and_omits_absent_options() {
        let i = item();
        let m = encode(&i).unwrap();
        assert!(
            !m.contains_key("hook_audit"),
            "absent option must not be stored"
        );
        assert!(!m.contains_key("error_code"));
        assert!(matches!(m.get("task_id"), Some(AttributeValue::S(_))));
        assert!(matches!(m.get("expires_at"), Some(AttributeValue::N(s)) if s == "1700086400"));
        assert_eq!(decode(m).unwrap(), i);
    }

    #[test]
    fn stored_item_has_no_secret_bearing_attributes() {
        let m = encode(&item()).unwrap();
        for k in m.keys() {
            let k = k.to_lowercase();
            assert!(!k.contains("credential") && !k.contains("secret") && !k.contains("url"));
        }
    }

    #[test]
    fn malformed_items_are_rejected() {
        let mut m = encode(&item()).unwrap();
        m.remove("state_rank");
        assert!(decode(m).is_err());
    }

    #[test]
    fn stored_item_carries_index_attributes_and_decodes_without_them() {
        let i = item();
        let m = encode(&i).unwrap();
        assert!(matches!(m.get("status"), Some(AttributeValue::S(s)) if s == "PENDING"));
        assert!(matches!(m.get("deadline"), Some(AttributeValue::N(s)) if s == "1700000000000"));
        assert_eq!(decode(m).unwrap(), i);
    }

    #[test]
    fn running_task_uses_registry_limits_or_falls_back_to_unknown() {
        let mut r = item().record;
        r.state_history.push(StateEntry {
            state: TaskState::Running,
            at: 1_700_000_005_000,
        });
        let known = |_: &str| Some((60, OutputKind::Prefix));
        let t = running_task_from_record(&r, &known).unwrap();
        assert_eq!(t.running_since, 1_700_000_005_000);
        assert_eq!(
            (t.timeout_seconds, t.output, t.cause),
            (60, OutputKind::Prefix, CauseHint::TimedOut)
        );
        let unknown = |_: &str| None;
        let t = running_task_from_record(&r, &unknown).unwrap();
        assert_eq!(
            (t.timeout_seconds, t.cause),
            (FALLBACK_TIMEOUT_SECONDS, CauseHint::Unclear)
        );
        r.state_history.push(StateEntry {
            state: TaskState::Succeeded,
            at: 1_700_000_006_000,
        });
        assert!(running_task_from_record(&r, &known).is_none());
    }
}
