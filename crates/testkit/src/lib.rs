//! Shared property-test helper (test-only; used as a dev-dependency).
//!
//! Every property test in the workspace must run at least [`MIN_CASES`] iterations and carry a
//! tag comment of the form `// Feature: tenant-task-runner, Property N: <title>`.
//! Use [`config`] (or [`config_with_cases`]) to build the proptest configuration, and
//! [`property_tag`] to build the tag string that tests can assert on or log.

use proptest::test_runner::Config;

/// Feature name used in every property tag.
pub const FEATURE: &str = "tenant-task-runner";

/// Minimum number of iterations for any property test.
pub const MIN_CASES: u32 = 100;

/// Default proptest config: exactly [`MIN_CASES`] iterations.
pub fn config() -> Config {
    config_with_cases(MIN_CASES)
}

/// Config with a caller-chosen case count, never lower than [`MIN_CASES`].
pub fn config_with_cases(cases: u32) -> Config {
    Config {
        cases: cases.max(MIN_CASES),
        ..Config::default()
    }
}

/// The tag line for property `n`, e.g. `// Feature: tenant-task-runner, Property 3: title`.
pub fn property_tag(n: u32, title: &str) -> String {
    format!("// Feature: {FEATURE}, Property {n}: {title}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn config_enforces_minimum() {
        assert_eq!(config().cases, 100);
        assert_eq!(config_with_cases(5).cases, 100);
        assert_eq!(config_with_cases(500).cases, 500);
    }

    #[test]
    fn tag_format() {
        assert_eq!(
            property_tag(7, "Round trip"),
            "// Feature: tenant-task-runner, Property 7: Round trip"
        );
    }

    proptest! {
        #![proptest_config(config())]
        // Feature: tenant-task-runner, Property 0: helper never lowers the case floor
        #[test]
        fn cases_never_below_floor(n in 0u32..1000) {
            prop_assert!(config_with_cases(n).cases >= MIN_CASES);
        }
    }
}
