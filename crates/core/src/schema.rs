//! Versioned, language-neutral JSON Schemas (R-NFR-08). The files live in `schemas/v1/` so
//! tenants and hooks in any language can consume them directly.

pub const ENVELOPE_V1: &str = include_str!("../schemas/v1/envelope.schema.json");
pub const MARKER_V1: &str = include_str!("../schemas/v1/marker.schema.json");
pub const HOOK_REQUEST_V1: &str = include_str!("../schemas/v1/hook-request.schema.json");
pub const HOOK_RESPONSE_V1: &str = include_str!("../schemas/v1/hook-response.schema.json");
pub const ERROR_CODES_V1: &str = include_str!("../schemas/v1/error-codes.schema.json");
