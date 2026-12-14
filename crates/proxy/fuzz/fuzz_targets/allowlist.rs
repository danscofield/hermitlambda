#![no_main]
use hermit_proxy::allowlist::{normalize_host, DomainAllowlist};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let _ = normalize_host(text);
    if let Ok(list) = DomainAllowlist::new(text.split([',', '\n'])) {
        if let Some(host) = normalize_host(text) {
            let _ = list.matches(&host);
        }
    }
});
