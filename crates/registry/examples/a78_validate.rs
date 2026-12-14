//! Validates the registry file named by argv[1] with the real `validate_registry_with`, for the
//! deployed A-8 verification (task 13.9, `deploy/verify/a78_limits.py`). Prints `{"valid": bool,
//! "errors": [..]}`; error text is registry configuration text only.
use hermit_registry::{validate_registry_with, RegistryFile};
fn main() {
    let path = std::env::args().nth(1).expect("registry file path");
    let text = std::fs::read_to_string(path).expect("read registry");
    let file = RegistryFile::parse(&text).expect("parse registry");
    let out = match validate_registry_with(&file.task_types, &file.settings) {
        Ok(_) => serde_json::json!({ "valid": true, "errors": [] }),
        Err(errs) => serde_json::json!({
            "valid": false,
            "errors": errs.iter().map(|e| format!("{}: {}", e.field, e.message)).collect::<Vec<_>>(),
        }),
    };
    println!("{out}");
}
