//! Nintendo Switch title metadata and process-layout loading support.

#![forbid(unsafe_code)]

mod npdm;

pub use npdm::{
    Aci0Subsection, AslrSelectedRegions, NPDM_ACI0_HEADER_SIZE, NPDM_META_SIZE,
    NpdmError, NpdmInfo, NpdmSection, ProcessAddressSpaceLayout, ProcessMemoryCharges,
};

/// Returns the subsystem name for diagnostics and workspace smoke tests.
pub const fn subsystem_name() -> &'static str {
    "loader"
}
