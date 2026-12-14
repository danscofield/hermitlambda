//! `input_mode = s3` (R-INP-02..R-INP-05).
//!
//! Flow: [`S3InputService::begin_upload`] reserves a control-plane-generated key for the
//! caller and returns a presigned upload with a size cap, fixed content type and short
//! expiry. At submission, [`S3InputService::pin`] verifies the upload exists, fits the size
//! limit and belongs to the caller, then copies the exact uploaded version to a task-keyed
//! key the caller has no URL for, and returns a short-lived presigned GET for that exact
//! key (R-INP-04). Streaming input is not supported (R-INP-05): the only input paths are
//! inline and a fully uploaded, pinned object.
//!
//! All S3 operations and reservation state sit behind traits so no AWS access is needed.
use crate::auth::Principal;
use std::fmt;
use uuid::Uuid;

/// Fixed content type for every input upload (R-INP-02).
pub const INPUT_CONTENT_TYPE: &str = "application/octet-stream";
/// Lifetime of the presigned upload, in seconds (R-INP-02).
pub const UPLOAD_TTL_SECS: u32 = 300;
/// Lifetime of the presigned GET handed to the tenant, in seconds (R-INP-04).
pub const INPUT_GET_TTL_SECS: u32 = 300;
/// Prefix of caller-writable upload keys.
pub const UPLOAD_PREFIX: &str = "inputs/uploads/";
/// Prefix of pinned, task-keyed input keys. Callers never receive a URL under this prefix.
pub const PINNED_PREFIX: &str = "inputs/tasks/";

/// Control-plane-generated upload key for an upload id.
pub fn upload_key(upload_id: Uuid) -> String {
    format!("{UPLOAD_PREFIX}{}", upload_id.as_hyphenated())
}

/// Task-keyed pinned key for a task id.
pub fn pinned_key(task_id: Uuid) -> String {
    format!("{PINNED_PREFIX}{}/input", task_id.as_hyphenated())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageError;

/// A presigned upload (presigned POST) whose policy enforces the size cap and content type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignedUpload {
    pub url: String,
    /// Form fields the caller must send with the object.
    pub fields: Vec<(String, String)>,
}

/// What S3 reports about an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub size: u64,
    /// Version id; `None` only if bucket versioning is off.
    pub version_id: Option<String>,
    pub content_type: Option<String>,
    pub sha256: String,
}

/// S3 operations used for input handling.
pub trait InputObjectStore {
    /// Presigned POST for `key` with `content-length-range` `1..=max_bytes`, a fixed
    /// `Content-Type`, and expiry `ttl_secs`.
    fn presign_upload(
        &self,
        key: &str,
        content_type: &str,
        max_bytes: u64,
        ttl_secs: u32,
    ) -> Result<PresignedUpload, StorageError>;
    /// Metadata of the current version of `key`, or `None` if it does not exist.
    fn head(&self, key: &str) -> Result<Option<ObjectMeta>, StorageError>;
    /// Copy exactly `src_version` of `src_key` (current version if `None`) to `dst_key`,
    /// returning the destination's metadata.
    fn copy_pinned(
        &self,
        src_key: &str,
        src_version: Option<&str>,
        dst_key: &str,
    ) -> Result<ObjectMeta, StorageError>;
    /// Presigned GET for exactly `key` at `version`.
    fn presign_get(
        &self,
        key: &str,
        version: Option<&str>,
        ttl_secs: u32,
    ) -> Result<String, StorageError>;
    /// Best-effort removal of the caller-writable upload object after pinning.
    fn delete(&self, key: &str) -> Result<(), StorageError>;
}

/// A reserved upload key: who may submit it, for which task type, and until when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    pub owner: Principal,
    pub task_type: String,
    pub max_bytes: u64,
    pub expires_at_unix: u64,
}

/// Durable reservation state.
pub trait ReservationStore {
    fn put(&self, upload_id: Uuid, r: Reservation) -> Result<(), StorageError>;
    fn get(&self, upload_id: Uuid) -> Result<Option<Reservation>, StorageError>;
    /// Atomically claim a reservation. `Ok(true)` for exactly one caller.
    fn consume(&self, upload_id: Uuid) -> Result<bool, StorageError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S3InputError {
    /// The upload is missing, expired, already used, wrong task type, wrong owner, or has
    /// the wrong content type. One variant so ownership is not distinguishable (R-INP-03).
    InvalidInput,
    /// The uploaded object exceeds the size limit.
    InputTooLarge,
    /// Storage failure; nothing was handed to the tenant.
    Storage,
}

impl fmt::Display for S3InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            S3InputError::InvalidInput => "invalid input",
            S3InputError::InputTooLarge => "input too large",
            S3InputError::Storage => "storage error",
        })
    }
}

impl std::error::Error for S3InputError {}

impl From<StorageError> for S3InputError {
    fn from(_: StorageError) -> Self {
        S3InputError::Storage
    }
}

/// Response to an upload request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadGrant {
    pub upload_id: Uuid,
    pub upload: PresignedUpload,
}

/// Pinned input ready for the envelope (matches the dispatcher's `TaskInput::S3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedInput {
    pub url: String,
    pub key: String,
    pub size: u64,
    pub sha256: String,
}

pub struct S3InputService<S, R> {
    store: S,
    reservations: R,
}

impl<S: InputObjectStore, R: ReservationStore> S3InputService<S, R> {
    pub fn new(store: S, reservations: R) -> Self {
        Self {
            store,
            reservations,
        }
    }

    /// Reserve a control-plane-generated key for `owner` and presign the upload (R-INP-02).
    /// `max_input_bytes` is the task type's limit. The caller supplies nothing that reaches
    /// the key.
    pub fn begin_upload(
        &self,
        owner: &Principal,
        task_type: &str,
        max_input_bytes: u64,
        now_unix: u64,
    ) -> Result<UploadGrant, S3InputError> {
        let upload_id = Uuid::new_v4();
        let key = upload_key(upload_id);
        let upload = self.store.presign_upload(
            &key,
            INPUT_CONTENT_TYPE,
            max_input_bytes,
            UPLOAD_TTL_SECS,
        )?;
        self.reservations.put(
            upload_id,
            Reservation {
                owner: owner.clone(),
                task_type: task_type.to_string(),
                max_bytes: max_input_bytes,
                expires_at_unix: now_unix.saturating_add(u64::from(UPLOAD_TTL_SECS)),
            },
        )?;
        Ok(UploadGrant { upload_id, upload })
    }

    /// Verify and pin the upload `upload_id` for `task_id` (R-INP-03, R-INP-04).
    ///
    /// Order: reservation (owner, task type, expiry) -> existence, content type, size ->
    /// atomic claim -> copy of the exact verified version to the task key -> re-check of the
    /// copy's size -> presigned GET for that key only. The caller-writable object is deleted
    /// afterwards, so later overwrites cannot affect the task.
    pub fn pin(
        &self,
        owner: &Principal,
        task_type: &str,
        max_input_bytes: u64,
        upload_id: Uuid,
        task_id: Uuid,
        now_unix: u64,
    ) -> Result<PinnedInput, S3InputError> {
        let res = self
            .reservations
            .get(upload_id)?
            .ok_or(S3InputError::InvalidInput)?;
        if &res.owner != owner || res.task_type != task_type || now_unix > res.expires_at_unix {
            return Err(S3InputError::InvalidInput);
        }
        let limit = res.max_bytes.min(max_input_bytes);
        let src = upload_key(upload_id);
        let meta = self.store.head(&src)?.ok_or(S3InputError::InvalidInput)?;
        if meta.content_type.as_deref() != Some(INPUT_CONTENT_TYPE) {
            return Err(S3InputError::InvalidInput);
        }
        if meta.size > limit {
            return Err(S3InputError::InputTooLarge);
        }
        if !self.reservations.consume(upload_id)? {
            return Err(S3InputError::InvalidInput);
        }
        let dst = pinned_key(task_id);
        let copied = self
            .store
            .copy_pinned(&src, meta.version_id.as_deref(), &dst)?;
        if copied.size > limit {
            return Err(S3InputError::InputTooLarge);
        }
        let url = self
            .store
            .presign_get(&dst, copied.version_id.as_deref(), INPUT_GET_TTL_SECS)?;
        // Best effort: the pinned copy is what the task uses.
        let _ = self.store.delete(&src);
        Ok(PinnedInput {
            url,
            key: dst,
            size: copied.size,
            sha256: copied.sha256,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{authorize_submit, PolicyEvaluator, RequestAuth};
    use proptest::prelude::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeStore {
        objects: Mutex<HashMap<String, ObjectMeta>>,
        presigned_posts: Mutex<Vec<(String, String, u64, u32)>>,
        gets: Mutex<Vec<(String, Option<String>, u32)>>,
        copies: Mutex<Vec<(String, Option<String>, String)>>,
    }

    impl InputObjectStore for &FakeStore {
        fn presign_upload(
            &self,
            key: &str,
            ct: &str,
            max: u64,
            ttl: u32,
        ) -> Result<PresignedUpload, StorageError> {
            self.presigned_posts
                .lock()
                .unwrap()
                .push((key.into(), ct.into(), max, ttl));
            Ok(PresignedUpload {
                url: format!("https://up/{key}"),
                fields: vec![],
            })
        }
        fn head(&self, key: &str) -> Result<Option<ObjectMeta>, StorageError> {
            Ok(self.objects.lock().unwrap().get(key).cloned())
        }
        fn copy_pinned(
            &self,
            s: &str,
            v: Option<&str>,
            d: &str,
        ) -> Result<ObjectMeta, StorageError> {
            self.copies
                .lock()
                .unwrap()
                .push((s.into(), v.map(Into::into), d.into()));
            let mut o = self.objects.lock().unwrap();
            let m = o.get(s).cloned().ok_or(StorageError)?;
            let m2 = ObjectMeta {
                version_id: Some("pinned-v".into()),
                ..m
            };
            o.insert(d.into(), m2.clone());
            Ok(m2)
        }
        fn presign_get(
            &self,
            key: &str,
            v: Option<&str>,
            ttl: u32,
        ) -> Result<String, StorageError> {
            self.gets
                .lock()
                .unwrap()
                .push((key.into(), v.map(Into::into), ttl));
            Ok(format!("https://get/{key}"))
        }
        fn delete(&self, key: &str) -> Result<(), StorageError> {
            self.objects.lock().unwrap().remove(key);
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeRes(Mutex<HashMap<Uuid, Reservation>>);

    impl ReservationStore for &FakeRes {
        fn put(&self, id: Uuid, r: Reservation) -> Result<(), StorageError> {
            self.0.lock().unwrap().insert(id, r);
            Ok(())
        }
        fn get(&self, id: Uuid) -> Result<Option<Reservation>, StorageError> {
            Ok(self.0.lock().unwrap().get(&id).cloned())
        }
        fn consume(&self, id: Uuid) -> Result<bool, StorageError> {
            Ok(self.0.lock().unwrap().remove(&id).is_some())
        }
    }

    struct AllowAll;
    impl PolicyEvaluator for AllowAll {
        fn is_allowed(&self, _c: &str, _a: &str, _r: &str) -> bool {
            true
        }
    }

    fn principal(user: &str) -> Principal {
        let auth = RequestAuth::SigV4 {
            caller_arn: format!("arn:aws:iam::111122223333:user/{user}"),
        };
        authorize_submit(&AllowAll, &auth, "t").unwrap()
    }

    fn put_object(f: &FakeStore, id: Uuid, size: u64, ct: &str) {
        f.objects.lock().unwrap().insert(
            upload_key(id),
            ObjectMeta {
                size,
                version_id: Some("v1".into()),
                content_type: Some(ct.into()),
                sha256: "h".into(),
            },
        );
    }

    #[test]
    fn upload_is_capped_fixed_type_short_lived_and_server_keyed() {
        let (f, r) = (FakeStore::default(), FakeRes::default());
        let svc = S3InputService::new(&f, &r);
        let g = svc.begin_upload(&principal("a"), "t", 1000, 10).unwrap();
        let posts = f.presigned_posts.lock().unwrap();
        assert_eq!(
            posts[0],
            (
                upload_key(g.upload_id),
                INPUT_CONTENT_TYPE.into(),
                1000,
                UPLOAD_TTL_SECS
            )
        );
    }

    #[test]
    fn pins_exact_version_and_grants_only_pinned_key() {
        let (f, r) = (FakeStore::default(), FakeRes::default());
        let svc = S3InputService::new(&f, &r);
        let a = principal("a");
        let g = svc.begin_upload(&a, "t", 1000, 10).unwrap();
        put_object(&f, g.upload_id, 500, INPUT_CONTENT_TYPE);
        let task = Uuid::new_v4();
        let p = svc.pin(&a, "t", 1000, g.upload_id, task, 20).unwrap();
        assert_eq!(p.key, pinned_key(task));
        assert_eq!(p.size, 500);
        assert_eq!(
            f.copies.lock().unwrap()[0],
            (upload_key(g.upload_id), Some("v1".into()), pinned_key(task))
        );
        assert_eq!(
            f.gets.lock().unwrap()[0],
            (
                pinned_key(task),
                Some("pinned-v".into()),
                INPUT_GET_TTL_SECS
            )
        );
        // Upload object removed and reservation consumed: no reuse.
        assert!(f
            .objects
            .lock()
            .unwrap()
            .get(&upload_key(g.upload_id))
            .is_none());
        assert_eq!(
            svc.pin(&a, "t", 1000, g.upload_id, Uuid::new_v4(), 20),
            Err(S3InputError::InvalidInput)
        );
    }

    #[test]
    fn rejects_other_owner_missing_object_wrong_type_expired_and_oversize() {
        let (f, r) = (FakeStore::default(), FakeRes::default());
        let svc = S3InputService::new(&f, &r);
        let (a, b) = (principal("a"), principal("b"));
        let g = svc.begin_upload(&a, "t", 1000, 10).unwrap();
        let t = Uuid::new_v4();
        // No object yet.
        assert_eq!(
            svc.pin(&a, "t", 1000, g.upload_id, t, 20),
            Err(S3InputError::InvalidInput)
        );
        put_object(&f, g.upload_id, 500, INPUT_CONTENT_TYPE);
        // Different owner looks identical to a missing upload and does not burn the reservation.
        assert_eq!(
            svc.pin(&b, "t", 1000, g.upload_id, t, 20),
            Err(S3InputError::InvalidInput)
        );
        assert_eq!(
            svc.pin(&a, "other", 1000, g.upload_id, t, 20),
            Err(S3InputError::InvalidInput)
        );
        assert_eq!(
            svc.pin(
                &a,
                "t",
                1000,
                g.upload_id,
                t,
                10 + u64::from(UPLOAD_TTL_SECS) + 1
            ),
            Err(S3InputError::InvalidInput)
        );
        assert_eq!(
            svc.pin(&a, "t", 100, g.upload_id, t, 20),
            Err(S3InputError::InputTooLarge)
        );
        put_object(&f, g.upload_id, 500, "text/html");
        assert_eq!(
            svc.pin(&a, "t", 1000, g.upload_id, t, 20),
            Err(S3InputError::InvalidInput)
        );
        assert!(f.copies.lock().unwrap().is_empty());
        put_object(&f, g.upload_id, 500, INPUT_CONTENT_TYPE);
        assert!(svc.pin(&a, "t", 1000, g.upload_id, t, 20).is_ok());
    }

    proptest! {
        /// **Validates: Requirements R-INP-03**
        #[test]
        fn size_over_limit_never_copies(limit in 1u64..10_000, extra in 1u64..10_000) {
            let (f, r) = (FakeStore::default(), FakeRes::default());
            let svc = S3InputService::new(&f, &r);
            let a = principal("a");
            let g = svc.begin_upload(&a, "t", limit, 0).unwrap();
            put_object(&f, g.upload_id, limit + extra, INPUT_CONTENT_TYPE);
            prop_assert_eq!(svc.pin(&a, "t", limit, g.upload_id, Uuid::new_v4(), 1), Err(S3InputError::InputTooLarge));
            prop_assert!(f.copies.lock().unwrap().is_empty());
            prop_assert!(f.gets.lock().unwrap().is_empty());
        }
    }
}
