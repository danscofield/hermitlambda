//! DynamoDB condition expressions the production adapter must send. The in-memory table
//! implements exactly these conditions.
//!
//! Attribute names: `task_id` (partition key), `state_rank`, `hook_audit`, `retired`,
//! `expires_at` (TTL attribute, epoch seconds; enable TTL on this name in the table).

/// TTL attribute name to enable on the table (R-RET-01).
pub const TTL_ATTRIBUTE: &str = "expires_at";

/// `PutItem` condition for creating a task.
pub const CREATE_CONDITION: &str = "attribute_not_exists(task_id)";

/// `UpdateItem` condition for every state change. `:to_rank` is 1 for RUNNING and 2 for any
/// terminal state. Because a terminal item has rank 2 and no target exceeds 2, terminal items
/// can never be updated, and a repeated or backward write fails the condition.
pub const TRANSITION_CONDITION: &str = "attribute_exists(task_id) AND state_rank < :to_rank";

/// `UpdateItem` condition for recording hook audit data once on a non-terminal task.
pub const AUDIT_CONDITION: &str =
    "attribute_exists(task_id) AND state_rank < :terminal_rank AND attribute_not_exists(hook_audit)";
