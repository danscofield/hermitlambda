//! hermit-cli: deployer tooling.
//!
//! * `hook dry-run`: runs a scope-down hook on a sample task and prints the composed session
//!   policy and lint result (R-HOOK-10). Reuses the CVM's `compose_policy` and the hooks crate's
//!   `lint`, so the output matches what the CVM would do.
//! * `validate-registry`: validates a registry file for deployment gating (R-REG-06, R-TOP-02).
//!
//! Exit status: 0 on success, 1 when validation or lint fails, 2 on usage or I/O errors.
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use hermit_core::{Delivery as CoreDelivery, TaskId, TaskTypeId};
use hermit_cvm::vend::{compose_policy, OutputGrant};
use hermit_hooks::builtin::builtin_hook;
use hermit_hooks::invoker::{invoke_hook, HookLambda, LambdaError};
use hermit_hooks::request::build_request;
use hermit_hooks::{
    lint, parse_response, HookKind, HookRequest, HookResponse, HookTaskMetadata, LintContext,
};
use hermit_registry::{
    validate_registry_with, Credentials, Delivery, HookSelector, OutputAccess, RegistryFile,
    TaskTypeConfig,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const USAGE: &str = "\
usage:
  hermitlambda hook dry-run --registry <file> --task-type <id> [options]
      --task-id <uuid>             sample task id (default: random)
      --owner <name>               sample owner (default: sample-owner)
      --input <file>               sample task input (default: empty)
      --hook-command <program>     run a custom hook as a program: request JSON on stdin,
                                   response JSON on stdout
      --hook-response <file>       use a recorded hook response instead of running a hook
      --allow-managed-policy <arn> managed policy ARN the hook may return (repeatable)
  hermit-cli validate-registry --control-plane-account <id> <file>";

/// Process entry point: runs against the real argv, stdout and stderr.
pub fn run_from_env() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    run(&args, &mut std::io::stdout(), &mut std::io::stderr())
}

/// Runs a command and returns the exit status.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match a.as_slice() {
        ["validate-registry", rest @ ..] => validate_registry_cmd(rest, out, err),
        ["hook", "dry-run", rest @ ..] => dry_run_cmd(rest, out, err),
        _ => Err(Failure::Usage("unknown command".into())),
    };
    match result {
        Ok(code) => code,
        Err(Failure::Usage(m)) => {
            let _ = writeln!(err, "error: {m}\n{USAGE}");
            2
        }
        Err(Failure::Io(m)) => {
            let _ = writeln!(err, "error: {m}");
            2
        }
    }
}

enum Failure {
    Usage(String),
    Io(String),
}

fn io_err(what: &str, e: impl std::fmt::Display) -> Failure {
    Failure::Io(format!("{what}: {e}"))
}

type Flags<'a> = Vec<(&'a str, &'a str)>;

/// Splits `--flag value` pairs and positional arguments.
fn parse_flags<'a>(args: &[&'a str], known: &[&str]) -> Result<(Flags<'a>, Vec<&'a str>), Failure> {
    let (mut flags, mut pos) = (Vec::new(), Vec::new());
    let mut it = args.iter();
    while let Some(&arg) = it.next() {
        if arg.starts_with("--") {
            if !known.contains(&arg) {
                return Err(Failure::Usage(format!("unknown option {arg}")));
            }
            let v = it
                .next()
                .ok_or_else(|| Failure::Usage(format!("{arg} needs a value")))?;
            flags.push((arg, *v));
        } else {
            pos.push(arg);
        }
    }
    Ok((flags, pos))
}

fn flag<'a>(flags: &[(&str, &'a str)], name: &str) -> Option<&'a str> {
    flags
        .iter()
        .rev()
        .find(|(k, _)| *k == name)
        .map(|(_, v)| *v)
}

// ---------------------------------------------------------------------------------------------
// validate-registry
// ---------------------------------------------------------------------------------------------

fn validate_registry_cmd(
    args: &[&str],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, Failure> {
    let (flags, pos) = parse_flags(args, &["--control-plane-account"])?;
    let [path] = pos.as_slice() else {
        return Err(Failure::Usage("expected exactly one registry file".into()));
    };
    let text = std::fs::read_to_string(path).map_err(|e| io_err(path, e))?;
    let file = match RegistryFile::parse(&text) {
        Ok(f) => f,
        Err(e) => {
            let _ = writeln!(err, "error: {path}: {e}");
            return Ok(1);
        }
    };
    let mut settings = file.settings.clone();
    if let Some(acct) = flag(&flags, "--control-plane-account") {
        settings.control_plane_account = Some(acct.to_owned());
    }
    match validate_registry_with(&file.task_types, &settings) {
        Ok(reg) => {
            for w in reg.warnings() {
                let _ = writeln!(out, "warning: {w}");
            }
            let _ = writeln!(out, "ok: {} task type(s) valid", reg.len());
            Ok(0)
        }
        Err(errors) => {
            for e in &errors {
                let _ = writeln!(err, "error: {e}");
            }
            Ok(1)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// hook dry-run
// ---------------------------------------------------------------------------------------------

/// Runs a hook as a local program: request JSON on stdin, response JSON on stdout.
struct CommandHook;

impl HookLambda for CommandHook {
    fn invoke(
        &self,
        program: &str,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, LambdaError> {
        let fail = |e: std::io::Error| LambdaError::Failed(e.to_string());
        let mut child = Command::new(program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(fail)?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| LambdaError::Failed("no stdin".into()))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| LambdaError::Failed("no stdout".into()))?;
        let payload = payload.to_vec();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&payload);
        });
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = tx.send(stdout.read_to_end(&mut buf).map(|_| buf));
        });
        match rx.recv_timeout(timeout) {
            Ok(Ok(bytes)) => {
                let status = child.wait().map_err(fail)?;
                if status.success() {
                    Ok(bytes)
                } else {
                    Err(LambdaError::Failed(format!("hook exited with {status}")))
                }
            }
            Ok(Err(e)) => Err(fail(e)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(LambdaError::Timeout)
            }
        }
    }
}

fn dry_run_cmd(args: &[&str], out: &mut dyn Write, err: &mut dyn Write) -> Result<i32, Failure> {
    let (flags, pos) = parse_flags(
        args,
        &[
            "--registry",
            "--task-type",
            "--task-id",
            "--owner",
            "--input",
            "--hook-command",
            "--hook-response",
            "--allow-managed-policy",
        ],
    )?;
    if !pos.is_empty() {
        return Err(Failure::Usage("unexpected positional argument".into()));
    }
    let need = |n: &str| flag(&flags, n).ok_or_else(|| Failure::Usage(format!("{n} is required")));
    let reg_path = need("--registry")?;
    let type_id = need("--task-type")?;

    let text = std::fs::read_to_string(reg_path).map_err(|e| io_err(reg_path, e))?;
    let file = RegistryFile::parse(&text).map_err(|e| io_err(reg_path, e))?;
    let reg = validate_registry_with(&file.task_types, &file.settings).map_err(|errs| {
        let list: Vec<String> = errs.iter().map(ToString::to_string).collect();
        Failure::Io(format!("{reg_path} is invalid: {}", list.join("; ")))
    })?;
    let cfg = reg
        .get(type_id)
        .ok_or_else(|| Failure::Usage(format!("task type `{type_id}` is not in the registry")))?;

    let task_id = match flag(&flags, "--task-id") {
        Some(s) => TaskId::parse(s)
            .map_err(|_| Failure::Usage("--task-id must be a lowercase UUIDv4".into()))?,
        None => TaskId::new(),
    };
    let input = match flag(&flags, "--input") {
        Some(p) => std::fs::read(p).map_err(|e| io_err(p, e))?,
        None => Vec::new(),
    };
    let allowlist: Vec<String> = flags
        .iter()
        .filter(|(k, _)| *k == "--allow-managed-policy")
        .map(|(_, v)| (*v).to_owned())
        .collect();

    let request = sample_request(
        cfg,
        &task_id,
        flag(&flags, "--owner").unwrap_or("sample-owner"),
        &input,
    )?;
    let (resp, kind) = obtain_response(cfg, &request, &flags)?;

    let grant = (cfg.output_access != OutputAccess::None)
        .then(|| {
            let arn = cfg.output_bucket.as_deref().unwrap_or_default();
            let bucket = arn.rsplit(":::").next().unwrap_or(arn);
            OutputGrant::new(bucket, &cfg.id, &task_id)
                .map_err(|e| Failure::Io(format!("output grant: {e}")))
        })
        .transpose()?;
    let ctx = LintContext {
        task_id: &task_id,
        kind,
        relax_task_id_scoping: false,
        managed_policy_allowlist: &allowlist,
        reserved_policy_chars: grant
            .as_ref()
            .map_or(0, |g| g.statement().to_string().chars().count() + 1),
    };

    let _ = writeln!(out, "task type: {}", cfg.id);
    let _ = writeln!(out, "task id:   {task_id}");
    let lint_result = lint(&resp, &ctx);

    // Mirrors the CVM: the delivered session carries the grant only for scoped output.
    let wants_creds =
        cfg.output_access == OutputAccess::Scoped || cfg.credentials == Credentials::Scoped;
    let merge = (cfg.output_access == OutputAccess::Scoped)
        .then_some(grant.as_ref())
        .flatten();
    let _ = writeln!(out, "\ncomposed session policy:");
    if !wants_creds {
        let _ = writeln!(
            out,
            "  (none: this task type receives no delivered credentials)"
        );
    } else {
        match compose_policy(&resp.session_policy, merge.map(OutputGrant::statement)) {
            Ok(doc) => {
                let _ = writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&doc).unwrap_or_default()
                );
            }
            Err(e) => {
                let _ = writeln!(out, "  composition failed: {e}");
                let _ = writeln!(err, "error: policy composition failed: {e}");
                return Ok(1);
            }
        }
    }
    let _ = writeln!(out, "\nmanaged policy ARNs: {:?}", resp.managed_policy_arns);
    let _ = writeln!(
        out,
        "session tags: {}",
        serde_json::to_string(&resp.session_tags).unwrap_or_default()
    );

    let _ = writeln!(out, "\nlint result:");
    match lint_result {
        Ok(()) => {
            let _ = writeln!(out, "  ok");
            Ok(0)
        }
        Err(vs) => {
            for v in &vs {
                let _ = writeln!(out, "  violation: {v}");
            }
            let _ = writeln!(
                err,
                "error: hook response rejected by lint ({} violation(s))",
                vs.len()
            );
            Ok(1)
        }
    }
}

fn sample_request(
    cfg: &TaskTypeConfig,
    task_id: &TaskId,
    owner: &str,
    input: &[u8],
) -> Result<HookRequest, Failure> {
    let digest = Sha256::digest(input);
    let input_sha256: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let task_type = TaskTypeId::parse(&cfg.id)
        .map_err(|_| Failure::Io(format!("bad task type id {}", cfg.id)))?;
    let meta = HookTaskMetadata {
        task_id: *task_id,
        task_type,
        owner: owner.to_owned(),
        delivery: match cfg.delivery {
            Delivery::S3 => CoreDelivery::S3,
            Delivery::Stream => CoreDelivery::Stream,
        },
        timeout_seconds: cfg.timeout_seconds,
        input_size: input.len() as u64,
        input_sha256,
    };
    let config = if cfg.scope_down_config.is_null() {
        Value::Object(Default::default())
    } else {
        cfg.scope_down_config.clone()
    };
    Ok(build_request(meta, config, cfg.pass_input, input))
}

fn obtain_response(
    cfg: &TaskTypeConfig,
    request: &HookRequest,
    flags: &[(&str, &str)],
) -> Result<(HookResponse, HookKind), Failure> {
    let custom = matches!(cfg.scope_down, Some(HookSelector::Custom { .. }));
    if let Some(p) = flag(flags, "--hook-response") {
        let bytes = std::fs::read(p).map_err(|e| io_err(p, e))?;
        let resp = parse_response(&bytes).map_err(|e| io_err(p, e))?;
        let kind = if custom {
            HookKind::Custom
        } else {
            HookKind::Builtin
        };
        return Ok((resp, kind));
    }
    if let Some(prog) = flag(flags, "--hook-command") {
        let resp = invoke_hook(&CommandHook, prog, request, None)
            .map_err(|e| Failure::Io(format!("hook failed: {e}")))?;
        return Ok((resp, HookKind::Custom));
    }
    match &cfg.scope_down {
        None | Some(HookSelector::Builtin) => {
            let resp = builtin_hook(request).map_err(|e| Failure::Io(format!("built-in hook failed: {e}")))?;
            Ok((resp, HookKind::Builtin))
        }
        Some(HookSelector::Custom { function_arn }) => Err(Failure::Usage(format!(
            "task type uses custom hook {function_arn}; pass --hook-command <program> or --hook-response <file>"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_str(args: &[&str]) -> (i32, String, String) {
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let code = run(&args, &mut o, &mut e);
        (
            code,
            String::from_utf8(o).unwrap(),
            String::from_utf8(e).unwrap(),
        )
    }

    const REG: &str = r#"{"task_types":[{"id":"shot","function":"arn:aws:lambda:us-east-1:222222222222:function:shot",
      "delivery":"s3","output_access":"scoped","credentials":"scoped","base_role":"arn:aws:iam::222222222222:role/b",
      "output_bucket":"arn:aws:s3:::my-out-bucket","scope_down":{"kind":"builtin"},"timeout_seconds":60,"max_input_bytes":1024,"input_mode":"inline","network":"none"}]}"#;

    fn tmp(name: &str, body: &str) -> String {
        let p = std::env::temp_dir().join(format!("hermit-cli-{}-{name}", std::process::id()));
        std::fs::write(&p, body).unwrap();
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn dry_run_builtin_prints_policy_and_lint() {
        let f = tmp("a.json", REG);
        let (code, out, _) = run_str(&["hook", "dry-run", "--registry", &f, "--task-type", "shot"]);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("s3:PutObject"));
        assert!(out.contains("outputs/shot/"));
        assert!(out.contains("lint result:\n  ok"));
    }

    #[test]
    fn dry_run_reports_lint_violations_and_fails() {
        let f = tmp("b.json", REG);
        let r = tmp(
            "b-resp.json",
            r#"{"api_version":1,"session_policy":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}}"#,
        );
        let (code, out, _) = run_str(&[
            "hook",
            "dry-run",
            "--registry",
            &f,
            "--task-type",
            "shot",
            "--hook-response",
            &r,
        ]);
        assert_eq!(code, 1);
        assert!(out.contains("violation:"));
    }

    #[test]
    fn validate_registry_warns_on_same_account() {
        let f = tmp("c.json", REG);
        let (code, out, _) = run_str(&[
            "validate-registry",
            "--control-plane-account",
            "222222222222",
            &f,
        ]);
        assert_eq!(code, 0);
        assert!(out.lines().any(|l| l.starts_with("warning")), "{out}");
    }

    #[test]
    fn validate_registry_fails_on_errors() {
        let f = tmp(
            "d.json",
            &REG.replace("\"timeout_seconds\":60", "\"timeout_seconds\":0"),
        );
        let (code, _, err) = run_str(&[
            "validate-registry",
            "--control-plane-account",
            "111111111111",
            &f,
        ]);
        assert_eq!(code, 1);
        assert!(err.contains("error:"));
    }

    #[test]
    fn unknown_command_is_usage_error() {
        assert_eq!(run_str(&["bogus"]).0, 2);
    }
}
