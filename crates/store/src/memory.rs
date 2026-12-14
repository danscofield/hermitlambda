//! In-memory [`TaskTable`] implementing the conditions in [`crate::expr`].

use crate::{state_rank, Item, TableError, TaskTable, TransitionWrite, WriteResult};
use hermit_core::{HookAudit, StateEntry, TaskId};
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Default)]
pub struct InMemoryTable {
    items: Mutex<HashMap<TaskId, Item>>,
}

impl InMemoryTable {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, HashMap<TaskId, Item>>, TableError> {
        self.items
            .lock()
            .map_err(|_| TableError("poisoned lock".into()))
    }
}

impl TaskTable for InMemoryTable {
    fn put_new(&self, item: Item) -> Result<WriteResult, TableError> {
        let mut m = self.lock()?;
        if m.contains_key(&item.record.task_id) {
            return Ok(WriteResult::ConditionFailed);
        }
        m.insert(item.record.task_id, item);
        Ok(WriteResult::Applied)
    }

    fn get(&self, id: &TaskId) -> Result<Option<Item>, TableError> {
        Ok(self.lock()?.get(id).cloned())
    }

    fn transition(&self, id: &TaskId, w: &TransitionWrite) -> Result<WriteResult, TableError> {
        let mut m = self.lock()?;
        let to_rank = state_rank(w.to);
        let Some(item) = m.get_mut(id) else {
            return Ok(WriteResult::ConditionFailed);
        };
        if item.state_rank >= to_rank {
            return Ok(WriteResult::ConditionFailed);
        }
        item.record.state_history.push(StateEntry {
            state: w.to,
            at: w.at,
        });
        item.state_rank = to_rank;
        item.retired = w.to.is_terminal();
        if w.error_code.is_some() {
            item.record.error_code = w.error_code.clone();
        }
        Ok(WriteResult::Applied)
    }

    fn set_hook_audit(&self, id: &TaskId, audit: &HookAudit) -> Result<WriteResult, TableError> {
        let mut m = self.lock()?;
        match m.get_mut(id) {
            Some(item) if item.state_rank < 2 && item.record.hook_audit.is_none() => {
                item.record.hook_audit = Some(audit.clone());
                Ok(WriteResult::Applied)
            }
            _ => Ok(WriteResult::ConditionFailed),
        }
    }
}
