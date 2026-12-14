//! hermit-store: the task store and the monotonic task state machine.
//!
//! The store talks to a [`TaskTable`], a thin seam that mirrors DynamoDB's conditional-write
//! semantics. The conditions the DynamoDB adapter must send are given as constants in [`expr`];
//! [`memory::InMemoryTable`] implements the same conditions for tests and local use. The
//! adapter itself (SDK client wiring) is deployment glue and lives outside this crate so that
//! the state machine has no AWS SDK dependency.
//!
//! Guarantees (R-DSP-07, R-TEN-02, R-OBS-01, R-RET-01, R-CVM-10):
//! - Transitions only move forward; a terminal state never changes. A write that would move
//!   backward, sideways, or out of a terminal state is a no-op ([`Transition::NoOp`]), which is
//!   how late markers and late stream events are absorbed.
//! - The record has no field for credentials, presigned URLs, or caller input.
//! - Every item carries a TTL attribute computed from the configured retention (default 24 h).
//! - A tenant ID (== task ID) is retired when its task reaches a terminal state and can never
//!   be dispatched again.

pub mod expr;
pub mod memory;

use hermit_core::{
    ErrorCode, HookAudit, Principal, StateEntry, TaskId, TaskRecord, TaskState, TaskTypeId,
    Timestamp,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Default retention for task records (R-RET-01).
pub const DEFAULT_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);

/// Forward-only ordering of states: `Pending` < `Running` < any terminal state.
pub fn state_rank(s: TaskState) -> u8 {
    match s {
        TaskState::Pending => 0,
        TaskState::Running => 1,
        _ => 2,
    }
}

/// Stored form of a task. `expires_at` is the DynamoDB TTL attribute (epoch seconds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub record: TaskRecord,
    /// Mirrors [`state_rank`] of the current state; the condition attribute for transitions.
    pub state_rank: u8,
    /// True once the task is terminal; the tenant ID must not be dispatched again (R-TEN-02).
    pub retired: bool,
    pub expires_at: u64,
}

/// A conditional state-change write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionWrite {
    pub to: TaskState,
    pub at: Timestamp,
    pub error_code: Option<ErrorCode>,
}

/// Result of a conditional write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteResult {
    Applied,
    /// The condition expression evaluated to false (or the item does not exist).
    ConditionFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("table error: {0}")]
pub struct TableError(pub String);

/// Conditional-write operations the store needs from DynamoDB. Each method is atomic.
pub trait TaskTable: Send + Sync {
    /// Put if `attribute_not_exists(task_id)` ([`expr::CREATE_CONDITION`]).
    fn put_new(&self, item: Item) -> Result<WriteResult, TableError>;
    fn get(&self, id: &TaskId) -> Result<Option<Item>, TableError>;
    /// Apply the transition if [`expr::TRANSITION_CONDITION`] holds with `:to_rank` set to
    /// `state_rank(w.to)`. On success: append the history entry, set `state_rank`, set
    /// `retired` when terminal, and set `error_code` when given.
    fn transition(&self, id: &TaskId, w: &TransitionWrite) -> Result<WriteResult, TableError>;
    /// Set `hook_audit` if [`expr::AUDIT_CONDITION`] holds.
    fn set_hook_audit(&self, id: &TaskId, audit: &HookAudit) -> Result<WriteResult, TableError>;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("task already exists")]
    AlreadyExists,
    #[error("task not found")]
    NotFound,
    #[error("a task cannot move back to PENDING")]
    InvalidTarget,
    #[error("an error code is only valid on a failed terminal state")]
    InvalidErrorCode,
    #[error("hook audit can be recorded once, before the task is terminal")]
    AuditRejected,
    #[error("tenant id is retired")]
    Retired,
    #[error("tenant id was already dispatched")]
    AlreadyDispatched,
    #[error("retention must be at least one second")]
    InvalidRetention,
    #[error(transparent)]
    Table(#[from] TableError),
}

/// Outcome of [`TaskStore::transition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    Applied,
    /// The write was not forward-moving (late marker, late stream event, repeat). State is
    /// unchanged.
    NoOp,
}

pub struct TaskStore<T: TaskTable> {
    table: T,
    retention: Duration,
}

impl<T: TaskTable> TaskStore<T> {
    pub fn new(table: T) -> Self {
        TaskStore {
            table,
            retention: DEFAULT_RETENTION,
        }
    }

    pub fn with_retention(table: T, retention: Duration) -> Result<Self, StoreError> {
        if retention < Duration::from_secs(1) {
            return Err(StoreError::InvalidRetention);
        }
        Ok(TaskStore { table, retention })
    }

    fn expires_at(&self, at: Timestamp) -> u64 {
        (at / 1000).saturating_add(self.retention.as_secs())
    }

    /// Records a new task in `PENDING` (R-OBS-01: id, type, owner, history only).
    pub fn create(
        &self,
        task_id: TaskId,
        task_type: TaskTypeId,
        owner: Principal,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let item = Item {
            record: TaskRecord {
                task_id,
                task_type,
                owner,
                state_history: vec![StateEntry {
                    state: TaskState::Pending,
                    at: now,
                }],
                hook_audit: None,
                error_code: None,
            },
            state_rank: state_rank(TaskState::Pending),
            retired: false,
            expires_at: self.expires_at(now),
        };
        match self.table.put_new(item)? {
            WriteResult::Applied => Ok(()),
            WriteResult::ConditionFailed => Err(StoreError::AlreadyExists),
        }
    }

    /// Reads a task. Items past their TTL are treated as absent even if DynamoDB has not
    /// deleted them yet.
    pub fn get(&self, id: &TaskId, now: Timestamp) -> Result<Option<TaskRecord>, StoreError> {
        Ok(self.get_item(id, now)?.map(|i| i.record))
    }

    fn get_item(&self, id: &TaskId, now: Timestamp) -> Result<Option<Item>, StoreError> {
        Ok(self.table.get(id)?.filter(|i| i.expires_at > now / 1000))
    }

    /// Moves a task forward. Returns [`Transition::NoOp`] when the task is already at or past
    /// the target (including any terminal state), so late events never change a task.
    pub fn transition(
        &self,
        id: &TaskId,
        to: TaskState,
        at: Timestamp,
        error_code: Option<ErrorCode>,
    ) -> Result<Transition, StoreError> {
        if to == TaskState::Pending {
            return Err(StoreError::InvalidTarget);
        }
        if error_code.is_some() && (!to.is_terminal() || to == TaskState::Succeeded) {
            return Err(StoreError::InvalidErrorCode);
        }
        let w = TransitionWrite { to, at, error_code };
        match self.table.transition(id, &w)? {
            WriteResult::Applied => Ok(Transition::Applied),
            WriteResult::ConditionFailed => match self.get_item(id, at)? {
                None => Err(StoreError::NotFound),
                Some(_) => Ok(Transition::NoOp),
            },
        }
    }

    /// Records CVM audit data (R-CVM-10). Allowed once, while the task is not terminal.
    pub fn record_hook_audit(
        &self,
        id: &TaskId,
        audit: &HookAudit,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        match self.table.set_hook_audit(id, audit)? {
            WriteResult::Applied => Ok(()),
            WriteResult::ConditionFailed => match self.get_item(id, now)? {
                None => Err(StoreError::NotFound),
                Some(_) => Err(StoreError::AuditRejected),
            },
        }
    }

    /// True if the tenant ID has been retired (its task is terminal). R-TEN-02.
    pub fn is_retired(&self, id: &TaskId, now: Timestamp) -> Result<bool, StoreError> {
        Ok(self.get_item(id, now)?.is_some_and(|i| i.retired))
    }

    /// Must be called before invoking the tenant function. Succeeds only for a known task that
    /// is still `PENDING`; a terminal task is [`StoreError::Retired`] and a task already
    /// `RUNNING` is [`StoreError::AlreadyDispatched`].
    pub fn check_dispatchable(&self, id: &TaskId, now: Timestamp) -> Result<(), StoreError> {
        let item = self.get_item(id, now)?.ok_or(StoreError::NotFound)?;
        if item.retired {
            return Err(StoreError::Retired);
        }
        match item.record.state() {
            Some(TaskState::Pending) => Ok(()),
            _ => Err(StoreError::AlreadyDispatched),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::InMemoryTable;
    use std::collections::BTreeMap;

    const T0: Timestamp = 1_000_000;

    fn store() -> TaskStore<InMemoryTable> {
        TaskStore::new(InMemoryTable::new())
    }

    fn new_task(s: &TaskStore<InMemoryTable>) -> TaskId {
        let id = TaskId::new();
        s.create(
            id,
            TaskTypeId::parse("screenshot").unwrap(),
            Principal::parse("arn:aws:iam::123456789012:role/caller").unwrap(),
            T0,
        )
        .unwrap();
        id
    }

    fn audit() -> HookAudit {
        HookAudit {
            hook_id: "builtin".into(),
            hook_version: "1".into(),
            api_version: 1,
            session_policy_sha256: "ab".repeat(32),
            session_tags: BTreeMap::new(),
            issued_at: T0,
            expires_at: T0 + 900_000,
        }
    }

    #[test]
    fn create_records_pending_with_owner_and_ttl() {
        let s = store();
        let id = new_task(&s);
        let r = s.get(&id, T0).unwrap().unwrap();
        assert_eq!(r.state(), Some(TaskState::Pending));
        assert_eq!(r.owner.as_str(), "arn:aws:iam::123456789012:role/caller");
        let item = s.table.get(&id).unwrap().unwrap();
        assert_eq!(item.expires_at, T0 / 1000 + 24 * 3600);
    }

    #[test]
    fn duplicate_create_is_rejected() {
        let s = store();
        let id = new_task(&s);
        let e = s.create(
            id,
            TaskTypeId::parse("x").unwrap(),
            Principal::parse("arn:a").unwrap(),
            T0,
        );
        assert_eq!(e, Err(StoreError::AlreadyExists));
    }

    #[test]
    fn forward_transitions_apply_and_record_history() {
        let s = store();
        let id = new_task(&s);
        assert_eq!(
            s.transition(&id, TaskState::Running, T0 + 1, None),
            Ok(Transition::Applied)
        );
        assert_eq!(
            s.transition(&id, TaskState::Failed, T0 + 2, Some(ErrorCode::Internal)),
            Ok(Transition::Applied)
        );
        let r = s.get(&id, T0).unwrap().unwrap();
        let states: Vec<_> = r.state_history.iter().map(|e| e.state).collect();
        assert_eq!(
            states,
            [TaskState::Pending, TaskState::Running, TaskState::Failed]
        );
        assert_eq!(r.error_code, Some(ErrorCode::Internal));
    }

    #[test]
    fn pending_can_go_straight_to_terminal() {
        let s = store();
        let id = new_task(&s);
        assert_eq!(
            s.transition(&id, TaskState::Failed, T0, None),
            Ok(Transition::Applied)
        );
    }

    #[test]
    fn terminal_state_is_immutable_and_late_events_are_noops() {
        let s = store();
        let id = new_task(&s);
        s.transition(&id, TaskState::Running, T0, None).unwrap();
        s.transition(&id, TaskState::Succeeded, T0, None).unwrap();
        for to in [
            TaskState::Running,
            TaskState::Succeeded,
            TaskState::Failed,
            TaskState::TimedOut,
            TaskState::ClientDisconnected,
            TaskState::Unknown,
        ] {
            assert_eq!(s.transition(&id, to, T0 + 5, None), Ok(Transition::NoOp));
        }
        let r = s.get(&id, T0).unwrap().unwrap();
        assert_eq!(r.state(), Some(TaskState::Succeeded));
        assert_eq!(r.state_history.len(), 3);
        assert_eq!(r.error_code, None);
    }

    #[test]
    fn repeat_running_is_noop_and_pending_target_is_invalid() {
        let s = store();
        let id = new_task(&s);
        s.transition(&id, TaskState::Running, T0, None).unwrap();
        assert_eq!(
            s.transition(&id, TaskState::Running, T0, None),
            Ok(Transition::NoOp)
        );
        assert_eq!(
            s.transition(&id, TaskState::Pending, T0, None),
            Err(StoreError::InvalidTarget)
        );
    }

    #[test]
    fn unknown_task_is_not_found_and_error_code_validated() {
        let s = store();
        assert_eq!(
            s.transition(&TaskId::new(), TaskState::Running, T0, None),
            Err(StoreError::NotFound)
        );
        let id = new_task(&s);
        assert_eq!(
            s.transition(&id, TaskState::Running, T0, Some(ErrorCode::Internal)),
            Err(StoreError::InvalidErrorCode)
        );
        assert_eq!(
            s.transition(&id, TaskState::Succeeded, T0, Some(ErrorCode::Internal)),
            Err(StoreError::InvalidErrorCode)
        );
    }

    #[test]
    fn hook_audit_is_recorded_once_and_not_after_terminal() {
        let s = store();
        let id = new_task(&s);
        s.record_hook_audit(&id, &audit(), T0).unwrap();
        assert_eq!(
            s.record_hook_audit(&id, &audit(), T0),
            Err(StoreError::AuditRejected)
        );
        assert_eq!(s.get(&id, T0).unwrap().unwrap().hook_audit, Some(audit()));

        let id2 = new_task(&s);
        s.transition(&id2, TaskState::Failed, T0, None).unwrap();
        assert_eq!(
            s.record_hook_audit(&id2, &audit(), T0),
            Err(StoreError::AuditRejected)
        );
        assert_eq!(
            s.record_hook_audit(&TaskId::new(), &audit(), T0),
            Err(StoreError::NotFound)
        );
    }

    #[test]
    fn stored_item_has_no_secret_bearing_fields() {
        let s = store();
        let id = new_task(&s);
        s.record_hook_audit(&id, &audit(), T0).unwrap();
        let json = serde_json::to_value(s.table.get(&id).unwrap().unwrap()).unwrap();
        let mut keys = Vec::new();
        collect_keys(&json, &mut keys);
        for k in keys {
            let k = k.to_lowercase();
            for bad in [
                "credential",
                "secret",
                "token",
                "url",
                "input",
                "access_key",
            ] {
                assert!(!k.contains(bad), "unexpected field {k}");
            }
        }
    }

    fn collect_keys(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, v) in m {
                    out.push(k.clone());
                    collect_keys(v, out);
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|v| collect_keys(v, out)),
            _ => {}
        }
    }

    #[test]
    fn ttl_uses_configured_retention_and_hides_expired_items() {
        let s = TaskStore::with_retention(InMemoryTable::new(), Duration::from_secs(60)).unwrap();
        let id = new_task(&s);
        assert_eq!(
            s.table.get(&id).unwrap().unwrap().expires_at,
            T0 / 1000 + 60
        );
        assert!(s.get(&id, T0 + 59_000).unwrap().is_some());
        assert!(s.get(&id, T0 + 60_000).unwrap().is_none());
        assert!(TaskStore::with_retention(InMemoryTable::new(), Duration::ZERO).is_err());
    }

    #[test]
    fn tenant_id_is_retired_after_terminal_state() {
        let s = store();
        let id = new_task(&s);
        assert_eq!(s.is_retired(&id, T0), Ok(false));
        assert_eq!(s.check_dispatchable(&id, T0), Ok(()));
        s.transition(&id, TaskState::Running, T0, None).unwrap();
        assert_eq!(
            s.check_dispatchable(&id, T0),
            Err(StoreError::AlreadyDispatched)
        );
        s.transition(&id, TaskState::TimedOut, T0, None).unwrap();
        assert_eq!(s.is_retired(&id, T0), Ok(true));
        assert_eq!(s.check_dispatchable(&id, T0), Err(StoreError::Retired));
    }

    #[test]
    fn failed_dispatch_retires_pending_task() {
        let s = store();
        let id = new_task(&s);
        s.transition(&id, TaskState::Failed, T0, Some(ErrorCode::Internal))
            .unwrap();
        assert_eq!(s.check_dispatchable(&id, T0), Err(StoreError::Retired));
        assert_eq!(
            s.check_dispatchable(&TaskId::new(), T0),
            Err(StoreError::NotFound)
        );
    }
}
