//! Authentication, owner derivation and per-task-type authorization
//! (R-API-11, R-API-12, R-API-13).
//!
//! SigV4 signature verification is performed by the IAM-authenticated front door; this module
//! consumes its outcome and fails closed. No request is ever treated as anonymous.

use std::fmt;

/// IAM action required to submit a task of a given type.
pub const ACTION_SUBMIT: &str = "hermitlambda:SubmitTask";
/// IAM action required to read a task of a given type.
pub const ACTION_READ: &str = "hermitlambda:ReadTask";

/// Authentication state of an incoming request as reported by the SigV4 layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestAuth {
    /// No SigV4 signature, or the signature did not verify.
    Unauthenticated,
    /// SigV4 verified; the caller ARN as reported by IAM (`arn:...:iam::...:user/...` or
    /// `arn:...:sts::...:assumed-role/Role/Session`).
    SigV4 { caller_arn: String },
}

/// The task owner: user ARN, or role ARN without session name (R-API-13).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Principal(String);

impl Principal {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// Missing or invalid SigV4 authentication (R-API-11).
    Unauthenticated,
    /// Authenticated principal kind is not supported (root, federated, other account types).
    UnsupportedPrincipal,
    /// IAM policy does not grant the required action for the task type (R-API-12).
    Forbidden,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AuthError::Unauthenticated => "unauthenticated",
            AuthError::UnsupportedPrincipal => "unsupported principal",
            AuthError::Forbidden => "forbidden",
        })
    }
}

impl std::error::Error for AuthError {}

fn valid_partition(p: &str) -> bool {
    matches!(p, "aws" | "aws-cn" | "aws-us-gov")
}

fn valid_account(a: &str) -> bool {
    a.len() == 12 && a.bytes().all(|b| b.is_ascii_digit())
}

fn valid_segment(s: &str) -> bool {
    !s.is_empty() && !s.contains(['/', '*', '?']) && s.bytes().all(|b| b.is_ascii_graphic())
}

/// Derive the owner from a caller ARN.
///
/// * `arn:P:iam::A:user/[path/]name` -> unchanged.
/// * `arn:P:sts::A:assumed-role/Role/Session` -> `arn:P:iam::A:role/Role`.
pub fn derive_owner(caller_arn: &str) -> Result<Principal, AuthError> {
    let parts: Vec<&str> = caller_arn.splitn(6, ':').collect();
    let [arn, partition, service, region, account, resource] = parts[..] else {
        return Err(AuthError::UnsupportedPrincipal);
    };
    if arn != "arn" || !valid_partition(partition) || !region.is_empty() || !valid_account(account)
    {
        return Err(AuthError::UnsupportedPrincipal);
    }
    match service {
        "iam" => {
            let path = resource
                .strip_prefix("user/")
                .ok_or(AuthError::UnsupportedPrincipal)?;
            if path.split('/').all(valid_segment) {
                Ok(Principal(caller_arn.to_string()))
            } else {
                Err(AuthError::UnsupportedPrincipal)
            }
        }
        "sts" => {
            let rest = resource
                .strip_prefix("assumed-role/")
                .ok_or(AuthError::UnsupportedPrincipal)?;
            let segs: Vec<&str> = rest.split('/').collect();
            match segs[..] {
                [role, session] if valid_segment(role) && valid_segment(session) => Ok(Principal(
                    format!("arn:{partition}:iam::{account}:role/{role}"),
                )),
                _ => Err(AuthError::UnsupportedPrincipal),
            }
        }
        _ => Err(AuthError::UnsupportedPrincipal),
    }
}

/// Re-reads an owner string that was stored by `derive_owner`. A stored owner is either a user
/// ARN (unchanged) or `arn:P:iam::A:role/Role` (the role form `derive_owner` produces), so this
/// accepts both. It is never applied to a caller's ARN: callers go through `derive_owner`.
pub fn parse_stored_owner(stored: &str) -> Result<Principal, AuthError> {
    let parts: Vec<&str> = stored.splitn(6, ':').collect();
    if let [arn, partition, "iam", region, account, resource] = parts[..] {
        if let Some(role) = resource.strip_prefix("role/") {
            if arn == "arn"
                && valid_partition(partition)
                && region.is_empty()
                && valid_account(account)
                && valid_segment(role)
            {
                return Ok(Principal(stored.to_string()));
            }
            return Err(AuthError::UnsupportedPrincipal);
        }
    }
    derive_owner(stored)
}

/// Authenticate a request. Anything other than a verified SigV4 caller is rejected.
pub fn authenticate(auth: &RequestAuth) -> Result<Principal, AuthError> {
    match auth {
        RequestAuth::Unauthenticated => Err(AuthError::Unauthenticated),
        RequestAuth::SigV4 { caller_arn } => derive_owner(caller_arn),
    }
}

/// IAM resource name for a task type, e.g. `task-type/screenshot`. Policies scope grants to
/// this resource.
pub fn task_type_resource(task_type: &str) -> String {
    format!("task-type/{task_type}")
}

/// Evaluates the caller's IAM policy. Implemented over IAM policy simulation / authorization
/// at the front door; kept abstract so it can be exercised without AWS.
pub trait PolicyEvaluator {
    /// True only on an explicit allow (default deny, explicit deny wins).
    fn is_allowed(&self, caller_arn: &str, action: &str, resource: &str) -> bool;
}

fn authorize(
    eval: &dyn PolicyEvaluator,
    auth: &RequestAuth,
    action: &str,
    task_type: &str,
) -> Result<Principal, AuthError> {
    let owner = authenticate(auth)?;
    let RequestAuth::SigV4 { caller_arn } = auth else {
        return Err(AuthError::Unauthenticated);
    };
    if eval.is_allowed(caller_arn, action, &task_type_resource(task_type)) {
        Ok(owner)
    } else {
        Err(AuthError::Forbidden)
    }
}

/// Authenticate and check submit permission for `task_type`. Must run before any registry
/// credential path, CVM, hook, STS or tenant call (R-API-12).
pub fn authorize_submit(
    eval: &dyn PolicyEvaluator,
    auth: &RequestAuth,
    task_type: &str,
) -> Result<Principal, AuthError> {
    authorize(eval, auth, ACTION_SUBMIT, task_type)
}

/// Authenticate and check read permission for `task_type`.
pub fn authorize_read(
    eval: &dyn PolicyEvaluator,
    auth: &RequestAuth,
    task_type: &str,
) -> Result<Principal, AuthError> {
    authorize(eval, auth, ACTION_READ, task_type)
}

#[cfg(test)]
mod tests {
    #[test]
    fn stored_owner_round_trips_for_roles_and_users() {
        let role = derive_owner("arn:aws:sts::123456789012:assumed-role/Caller/s1").unwrap();
        assert_eq!(parse_stored_owner(role.as_str()).unwrap(), role);
        let user = derive_owner("arn:aws:iam::123456789012:user/alice").unwrap();
        assert_eq!(parse_stored_owner(user.as_str()).unwrap(), user);
        assert!(parse_stored_owner("arn:aws:iam::123456789012:role/a/b").is_err());
        assert!(
            derive_owner(role.as_str()).is_err(),
            "callers can't present the role form"
        );
    }
    use super::*;
    use proptest::prelude::*;
    use std::collections::HashSet;

    struct Grants(HashSet<(String, String)>);
    impl PolicyEvaluator for Grants {
        fn is_allowed(&self, _caller: &str, action: &str, resource: &str) -> bool {
            self.0.contains(&(action.to_string(), resource.to_string()))
        }
    }

    fn sigv4(arn: &str) -> RequestAuth {
        RequestAuth::SigV4 {
            caller_arn: arn.into(),
        }
    }

    #[test]
    fn anonymous_rejected() {
        let g = Grants(HashSet::new());
        assert_eq!(
            authenticate(&RequestAuth::Unauthenticated),
            Err(AuthError::Unauthenticated)
        );
        assert_eq!(
            authorize_submit(&g, &RequestAuth::Unauthenticated, "t"),
            Err(AuthError::Unauthenticated)
        );
        assert_eq!(
            authorize_read(&g, &RequestAuth::Unauthenticated, "t"),
            Err(AuthError::Unauthenticated)
        );
    }

    #[test]
    fn user_owner_unchanged() {
        let a = "arn:aws:iam::123456789012:user/team/alice";
        assert_eq!(derive_owner(a).unwrap().as_str(), a);
    }

    #[test]
    fn role_owner_strips_session() {
        let p = derive_owner("arn:aws:sts::123456789012:assumed-role/Dev/s1").unwrap();
        assert_eq!(p.as_str(), "arn:aws:iam::123456789012:role/Dev");
    }

    #[test]
    fn unsupported_principals() {
        for a in [
            "arn:aws:iam::123456789012:root",
            "arn:aws:sts::123456789012:federated-user/bob",
            "arn:aws:sts::123456789012:assumed-role/Dev",
            "arn:aws:sts::123456789012:assumed-role/Dev/a/b",
            "arn:aws:iam::123456789012:user/",
            "arn:aws:iam::12345:user/a",
            "not-an-arn",
            "",
        ] {
            assert_eq!(derive_owner(a), Err(AuthError::UnsupportedPrincipal), "{a}");
        }
    }

    #[test]
    fn per_task_type_permissions() {
        let mut s = HashSet::new();
        s.insert((ACTION_SUBMIT.to_string(), task_type_resource("a")));
        s.insert((ACTION_READ.to_string(), task_type_resource("b")));
        let g = Grants(s);
        let who = sigv4("arn:aws:iam::123456789012:user/u");
        assert!(authorize_submit(&g, &who, "a").is_ok());
        assert_eq!(authorize_submit(&g, &who, "b"), Err(AuthError::Forbidden));
        assert!(authorize_read(&g, &who, "b").is_ok());
        assert_eq!(authorize_read(&g, &who, "a"), Err(AuthError::Forbidden));
    }

    proptest! {
        /// Property 6. **Validates: Requirements R-API-13**
        #[test]
        fn owner_is_pure_function_of_principal(
            acct in "[0-9]{12}",
            role in "[A-Za-z0-9+=,.@_-]{1,32}",
            s1 in "[A-Za-z0-9+=,.@_-]{1,32}",
            s2 in "[A-Za-z0-9+=,.@_-]{1,32}",
            user in "[A-Za-z0-9+=,.@_-]{1,32}",
        ) {
            let u = format!("arn:aws:iam::{acct}:user/{user}");
            let uo = derive_owner(&u).unwrap();
            prop_assert_eq!(uo.as_str(), u.as_str());
            let a = derive_owner(&format!("arn:aws:sts::{acct}:assumed-role/{role}/{s1}")).unwrap();
            let b = derive_owner(&format!("arn:aws:sts::{acct}:assumed-role/{role}/{s2}")).unwrap();
            prop_assert_eq!(&a, &b);
            prop_assert_eq!(a.as_str(), format!("arn:aws:iam::{acct}:role/{role}"));
        }
    }
}
