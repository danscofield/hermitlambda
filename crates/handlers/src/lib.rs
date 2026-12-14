//! Lambda handler binaries. Convention for tasks 12.10 to 12.13: replace the body of
//! `src/bin/<name>.rs` (the bin name equals the `target/lambda/<name>` directory) with a call to
//! `hermit_lambda_common::run`; add library dependencies to this crate's `Cargo.toml`.
pub mod finalization_support;
