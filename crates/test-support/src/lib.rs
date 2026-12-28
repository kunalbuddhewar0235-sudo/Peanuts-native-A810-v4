//! test-support subsystem for the Rust Nintendo Switch 1 emulator.

#![forbid(unsafe_code)]

/// Returns the subsystem name for diagnostics and workspace smoke tests.
pub const fn subsystem_name() -> &'static str {
    "test-support"
}
