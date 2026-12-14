use hermit_core::parse::*;
use hermit_core::schema::*;
use hermit_core::*;
use proptest::prelude::*;
use serde_json::{json, Value};

fn validator(schema: &str) -> jsonschema::Validator {
    let s: Value = serde_json::from_str(schema).unwrap();
    jsonschema::validator_for(&s).unwrap()
}

fn tid() -> TaskId {
    TaskId::new()
}

fn envelope(output: OutputTarget, creds: bool) -> Envelope {
    Envelope {
        schema_version: SCHEMA_VERSION,
        task_id: tid(),
        task_type: TaskTypeId::parse("screenshot").unwrap(),
        input: InputRef::Inline {
            data_b64: "aGk=".into(),
        },
        output,
        credentials: creds.then(|| ScopedCredentials {
            access_key_id: "AKIA".into(),
            secret_access_key: "secret".into(),
            session_token: "tok".into(),
            expiration: "2030-01-01T00:00:00Z".into(),
        }),
    }
}

fn all_envelopes() -> Vec<Envelope> {
    let presigned = OutputTarget::Presigned {
        claim: PresignedPutTarget {
            url: "https://b/k".into(),
            headers: [("If-None-Match".to_string(), "*".to_string())].into(),
        },
        objects: vec![PresignedPostTarget {
            url: "https://b".into(),
            fields: [("key".into(), "k".into())].into(),
        }],
    };
    let mut s3 = envelope(OutputTarget::None, false);
    s3.input = InputRef::S3 {
        url: "https://b/in".into(),
        key: "in".into(),
    };
    vec![
        envelope(OutputTarget::None, false),
        envelope(
            OutputTarget::Scoped {
                bucket: "b".into(),
                prefix: "outputs/t/x/".into(),
            },
            true,
        ),
        envelope(presigned, false),
        s3,
    ]
}

#[test]
fn envelope_round_trips_and_matches_schema() {
    let v = validator(ENVELOPE_V1);
    for e in all_envelopes() {
        let bytes = serde_json::to_vec(&e).unwrap();
        assert!(
            v.is_valid(&serde_json::from_slice::<Value>(&bytes).unwrap()),
            "{e:?}"
        );
        assert_eq!(parse_envelope(&bytes).unwrap(), e);
    }
}

#[test]
fn envelope_rejects_unknown_fields_and_bad_ids() {
    let v = validator(ENVELOPE_V1);
    let mut j = serde_json::to_value(&all_envelopes()[0]).unwrap();
    j["extra"] = json!(1);
    assert!(!v.is_valid(&j));
    assert!(parse_envelope(j.to_string().as_bytes()).is_err());
    let mut j = serde_json::to_value(&all_envelopes()[0]).unwrap();
    j["task_id"] = json!("00000000-0000-1000-8000-000000000000");
    assert!(!v.is_valid(&j));
    assert!(parse_envelope(j.to_string().as_bytes()).is_err());
    let mut j = serde_json::to_value(&all_envelopes()[0]).unwrap();
    j["schema_version"] = json!(2);
    assert!(!v.is_valid(&j));
    assert!(matches!(
        parse_envelope(j.to_string().as_bytes()),
        Err(ParseError::UnsupportedVersion(2))
    ));
}

#[test]
fn marker_round_trips_and_matches_schema() {
    let v = validator(MARKER_V1);
    let ms = [
        StatusMarker {
            status: MarkerStatus::Ok,
            error_code: None,
        },
        StatusMarker {
            status: MarkerStatus::Error,
            error_code: Some(ErrorCode::Timeout),
        },
        StatusMarker {
            status: MarkerStatus::Error,
            error_code: Some(ErrorCode::parse("INVALID_URL").unwrap()),
        },
    ];
    for m in ms {
        let bytes = serde_json::to_vec(&m).unwrap();
        assert!(v.is_valid(&serde_json::from_slice::<Value>(&bytes).unwrap()));
        assert_eq!(parse_marker(&bytes).unwrap(), m);
    }
}

#[test]
fn marker_rejects_bad_content() {
    let v = validator(MARKER_V1);
    for bad in [
        json!({"status":"ok","error_code":"INTERNAL"}),
        json!({"status":"error","error_code":"lower"}),
        json!({"status":"error","message":"leak"}),
        json!({"status":"done"}),
        json!({}),
    ] {
        assert!(!v.is_valid(&bad), "{bad}");
        assert!(parse_marker(bad.to_string().as_bytes()).is_err(), "{bad}");
    }
}

fn hook_request() -> HookRequest {
    HookRequest {
        api_version: 1,
        task: HookTaskMetadata {
            task_id: tid(),
            task_type: TaskTypeId::parse("t").unwrap(),
            owner: "arn:aws:iam::1:role/r".into(),
            delivery: Delivery::S3,
            timeout_seconds: 30,
            input_size: 2,
            input_sha256: "a".repeat(64),
        },
        config: json!({"k": [1, 2]}),
        input_b64: None,
    }
}

#[test]
fn hook_request_round_trips_and_matches_schema() {
    let v = validator(HOOK_REQUEST_V1);
    for input in [None, Some("aGk=".to_string())] {
        let mut r = hook_request();
        r.input_b64 = input;
        let bytes = serde_json::to_vec(&r).unwrap();
        assert!(v.is_valid(&serde_json::from_slice::<Value>(&bytes).unwrap()));
        assert_eq!(parse_hook_request(&bytes).unwrap(), r);
    }
}

#[test]
fn hook_response_round_trips_and_matches_schema() {
    let v = validator(HOOK_RESPONSE_V1);
    let full = HookResponse {
        api_version: 1,
        session_policy: json!({"Version":"2012-10-17","Statement":[]}),
        managed_policy_arns: vec!["arn:aws:iam::aws:policy/x".into()],
        session_tags: [("a".to_string(), "b".to_string())].into(),
        duration_seconds: Some(900),
    };
    let minimal = json!({"api_version":1,"session_policy":{}});
    for bytes in [
        serde_json::to_vec(&full).unwrap(),
        minimal.to_string().into_bytes(),
    ] {
        assert!(v.is_valid(&serde_json::from_slice::<Value>(&bytes).unwrap()));
        let r = parse_hook_response(&bytes).unwrap();
        assert_eq!(
            parse_hook_response(&serde_json::to_vec(&r).unwrap()).unwrap(),
            r
        );
    }
    assert!(matches!(
        parse_hook_response(br#"{"api_version":2,"session_policy":{}}"#),
        Err(ParseError::UnsupportedVersion(2))
    ));
    assert!(!v.is_valid(&json!({"api_version":1})));
}

#[test]
fn error_code_schema_matches_core_set() {
    let v = validator(ERROR_CODES_V1);
    for c in ErrorCode::CORE {
        assert!(v.is_valid(&json!(c.as_str())));
        assert_eq!(ErrorCode::parse(c.as_str()).unwrap(), c);
    }
    assert!(!v.is_valid(&json!("INVALID_URL")));
    assert!(ErrorCode::parse("bad code").is_err());
}

fn nested(depth: usize) -> Vec<u8> {
    let mut s = "[".repeat(depth);
    s.push_str(&"]".repeat(depth));
    s.into_bytes()
}

#[test]
fn rejects_oversized_input_for_every_parser() {
    let big = |n: usize| vec![b' '; n + 1];
    assert!(matches!(
        parse_marker(&big(MARKER_LIMITS.max_bytes)),
        Err(ParseError::TooLarge { .. })
    ));
    assert!(matches!(
        parse_envelope(&big(ENVELOPE_LIMITS.max_bytes)),
        Err(ParseError::TooLarge { .. })
    ));
    assert!(matches!(
        parse_hook_request(&big(HOOK_REQUEST_LIMITS.max_bytes)),
        Err(ParseError::TooLarge { .. })
    ));
    assert!(matches!(
        parse_hook_response(&big(HOOK_RESPONSE_LIMITS.max_bytes)),
        Err(ParseError::TooLarge { .. })
    ));
    assert!(matches!(
        parse_policy_document(&big(POLICY_LIMITS.max_bytes)),
        Err(ParseError::TooLarge { .. })
    ));
    assert!(matches!(
        parse_config(&big(CONFIG_LIMITS.max_bytes)),
        Err(ParseError::TooLarge { .. })
    ));
}

#[test]
fn rejects_too_deep_input_and_accepts_at_limit() {
    assert!(matches!(
        parse_policy_document(&nested(POLICY_LIMITS.max_depth + 1)),
        Err(ParseError::TooDeep { .. })
    ));
    assert!(matches!(
        parse_config(&nested(CONFIG_LIMITS.max_depth + 1)),
        Err(ParseError::TooDeep { .. })
    ));
    assert!(parse_policy_document(&nested(POLICY_LIMITS.max_depth)).is_ok());
    // Very deep input is rejected by the scan, not by stack exhaustion.
    assert!(matches!(
        parse_config(&nested(1_000_000)),
        Err(ParseError::TooLarge { .. } | ParseError::TooDeep { .. })
    ));
    let deep = format!(
        r#"{{"status":"ok","x":{}}}"#,
        String::from_utf8(nested(10)).unwrap()
    );
    assert!(matches!(
        parse_marker(deep.as_bytes()),
        Err(ParseError::TooDeep { .. })
    ));
}

#[test]
fn brackets_inside_strings_do_not_count_as_depth() {
    let s = format!(
        r#"{{"a":"{}"}}"#,
        "[".repeat(500) + r#"\""# + &"{".repeat(500)
    );
    assert!(parse_config(s.as_bytes()).is_ok());
}

#[test]
fn task_id_is_v4_canonical_only() {
    let id = TaskId::new();
    assert_eq!(TaskId::parse(&id.to_string()).unwrap(), id);
    assert!(TaskId::parse(&id.to_string().to_uppercase()).is_err());
    assert!(TaskId::parse("00000000-0000-0000-0000-000000000000").is_err());
    assert!(TaskId::parse("not-a-uuid").is_err());
}

#[test]
fn task_record_round_trips_without_secret_fields() {
    let r = TaskRecord {
        task_id: tid(),
        task_type: TaskTypeId::parse("t").unwrap(),
        owner: Principal::parse("arn:aws:iam::1:role/r").unwrap(),
        state_history: vec![
            StateEntry {
                state: TaskState::Pending,
                at: 1,
            },
            StateEntry {
                state: TaskState::Failed,
                at: 2,
            },
        ],
        hook_audit: None,
        error_code: Some(ErrorCode::Internal),
    };
    let j = serde_json::to_vec(&r).unwrap();
    assert_eq!(serde_json::from_slice::<TaskRecord>(&j).unwrap(), r);
    assert_eq!(r.state(), Some(TaskState::Failed));
    assert!(TaskState::Failed.is_terminal() && !TaskState::Running.is_terminal());
}

#[test]
fn enums_use_documented_wire_names() {
    assert_eq!(
        serde_json::to_string(&Network::EgressFiltered).unwrap(),
        "\"egress-filtered\""
    );
    assert_eq!(
        serde_json::to_string(&TaskState::ClientDisconnected).unwrap(),
        "\"CLIENT_DISCONNECTED\""
    );
    assert_eq!(
        serde_json::to_string(&OutputAccess::Presigned).unwrap(),
        "\"presigned\""
    );
    assert_eq!(serde_json::to_string(&InputMode::S3).unwrap(), "\"s3\"");
    assert_eq!(
        serde_json::to_string(&Credentials::Scoped).unwrap(),
        "\"scoped\""
    );
}

#[test]
fn credentials_are_redacted_in_debug() {
    let e = envelope(OutputTarget::None, true);
    assert!(!format!("{e:?}").contains("secret"));
}

proptest! {
    #![proptest_config(hermit_testkit::config())]

    // Feature: tenant-task-runner, Property 0: parsers never panic and honor bounds on arbitrary bytes
    #[test]
    fn parsers_bounded_on_arbitrary_input(bytes in proptest::collection::vec(any::<u8>(), 0..3000)) {
        let _ = parse_marker(&bytes);
        let _ = parse_envelope(&bytes);
        let r = parse_config(&bytes);
        if bytes.len() > CONFIG_LIMITS.max_bytes { prop_assert!(r.is_err()); }
    }

    // Feature: tenant-task-runner, Property 0: any marker built from the types round-trips
    #[test]
    fn marker_round_trip(err in proptest::option::of("[A-Z][A-Z0-9_]{0,63}")) {
        let m = match err {
            Some(c) => StatusMarker { status: MarkerStatus::Error, error_code: Some(ErrorCode::parse(&c).unwrap()) },
            None => StatusMarker { status: MarkerStatus::Ok, error_code: None },
        };
        let b = serde_json::to_vec(&m).unwrap();
        prop_assert_eq!(parse_marker(&b).unwrap(), m);
    }
}
