//! Nintendo Switch NPDM parsing and process address-space planning.
//!
//! This crate parses structural META/ACI0 data. It does not authenticate the
//! signed ACID descriptor or choose ASLR addresses; those remain separate stages.

#![forbid(unsafe_code)]

use core::fmt;
use switch1_memory::{GuestMemoryLayout, MAX_GUEST_ADDRESS_SPACE, MemoryRange};

/// Fixed size of the NPDM META header.
pub const NPDM_META_SIZE: usize = 0x80;
/// Minimum size of the ACI0 descriptor header.
pub const NPDM_ACI0_HEADER_SIZE: usize = 0x40;

/// A validated byte range inside an NPDM file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NpdmSection {
    /// Absolute byte offset from the beginning of the NPDM file.
    pub offset: usize,
    /// Section length in bytes.
    pub size: usize,
}

impl NpdmSection {
    /// Returns the exclusive end offset.
    pub const fn end(self) -> usize {
        self.offset + self.size
    }
}

/// ACI0 child-section descriptor; offset is relative to the ACI0 start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aci0Subsection {
    /// Offset relative to ACI0.
    pub offset: u32,
    /// Number of bytes in the subsection.
    pub size: u32,
}

/// Structural information extracted from an NPDM META and ACI0 descriptor.
///
/// ACID is retained as an opaque, bounds-checked section. This parser does not
/// verify its RSA signature or the ACID/ACI0 permission relationship.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpdmInfo {
    /// Raw META address-space flags.
    pub flags0: u8,
    /// Raw META security/extension flags.
    pub flags1: u8,
    /// Main-thread priority.
    pub main_thread_priority: u8,
    /// Main-thread preferred core number.
    pub main_thread_core: u8,
    /// Remote memory size field.
    pub remote_memory_size: u32,
    /// System-resource heap size.
    pub system_resource_size: u32,
    /// NPDM metadata version.
    pub version: u32,
    /// Main-thread stack-size requirement.
    pub main_thread_stack_size: u32,
    /// Fixed-width title name.
    pub name: [u8; 16],
    /// Fixed-width product code.
    pub product_code: [u8; 16],
    /// Program ID declared by ACI0.
    pub program_id: u64,
    /// Opaque ACID descriptor bytes; not cryptographically verified.
    pub acid_section: NpdmSection,
    /// Validated ACI0 descriptor bytes.
    pub aci0_section: NpdmSection,
    /// ACI0 file-access-control subsection.
    pub file_access_control: Aci0Subsection,
    /// ACI0 service-access-control subsection.
    pub service_access_control: Aci0Subsection,
    /// ACI0 kernel-capability subsection.
    pub kernel_capabilities: Aci0Subsection,
}

impl NpdmInfo {
    /// Parses META, validates both descriptor ranges, and extracts ACI0 fields.
    ///
    /// Authentication of ACID and validation of requested permissions against
    /// the signed descriptor must be completed by a separate title verifier.
    pub fn parse(data: &[u8]) -> Result<Self, NpdmError> {
        if data.len() < NPDM_META_SIZE {
            return Err(NpdmError::TruncatedMeta {
                actual: data.len(),
                required: NPDM_META_SIZE,
            });
        }
        if data.get(0..4) != Some(&b"META"[..]) {
            return Err(NpdmError::InvalidMagic { section: "META" });
        }

        let aci0_section = checked_file_section(
            data,
            "ACI0",
            read_u32(data, 0x70)?,
            read_u32(data, 0x74)?,
            NPDM_ACI0_HEADER_SIZE,
        )?;
        let acid_section = checked_file_section(
            data,
            "ACID",
            read_u32(data, 0x78)?,
            read_u32(data, 0x7C)?,
            8,
        )?;
        if aci0_section.offset % 0x10 != 0 {
            return Err(NpdmError::MisalignedSection {
                section: "ACI0",
                offset: aci0_section.offset,
                alignment: 0x10,
            });
        }
        if ranges_overlap(
            aci0_section.offset,
            aci0_section.end(),
            acid_section.offset,
            acid_section.end(),
        ) {
            return Err(NpdmError::OverlappingSections);
        }

        let aci0 = data.get(aci0_section.offset..aci0_section.end()).ok_or(
            NpdmError::InvalidSectionRange {
                section: "ACI0",
                offset: u32::try_from(aci0_section.offset).unwrap_or(u32::MAX),
                size: u32::try_from(aci0_section.size).unwrap_or(u32::MAX),
            },
        )?;
        if aci0.get(0..4) != Some(&b"ACI0"[..]) {
            return Err(NpdmError::InvalidMagic { section: "ACI0" });
        }

        let file_access_control = read_aci0_subsection(aci0, 0x20, 0x24, "ACI0 FAC")?;
        let service_access_control = read_aci0_subsection(aci0, 0x28, 0x2C, "ACI0 SAC")?;
        let kernel_capabilities = read_aci0_subsection(aci0, 0x30, 0x34, "ACI0 KAC")?;

        let mut name = [0_u8; 16];
        name.copy_from_slice(&data[0x20..0x30]);
        let mut product_code = [0_u8; 16];
        product_code.copy_from_slice(&data[0x30..0x40]);

        Ok(Self {
            flags0: data[0x0C],
            flags1: data[0x0D],
            main_thread_priority: data[0x0E],
            main_thread_core: data[0x0F],
            remote_memory_size: read_u32(data, 0x10)?,
            system_resource_size: read_u32(data, 0x14)?,
            version: read_u32(data, 0x18)?,
            main_thread_stack_size: read_u32(data, 0x1C)?,
            name,
            product_code,
            program_id: read_u64(aci0, 0x10)?,
            acid_section,
            aci0_section,
            file_access_control,
            service_access_control,
            kernel_capabilities,
        })
    }
}

/// ASLR-selected process regions supplied by the loader's address-space allocator.
///
/// The Stack/Alias windows are valid destination ranges for memory SVCs. The
/// main stack is the resident stack allocation and is accounted independently.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AslrSelectedRegions {
    /// Maximum heap reservation selected by the loader.
    pub heap_region: Option<MemoryRange>,
    /// Modern MapMemory Stack-state destination window.
    pub stack_region: Option<MemoryRange>,
    /// Legacy MapMemory Alias-state destination window.
    pub alias_region: Option<MemoryRange>,
    /// Loaded static-code allocation.
    pub static_code: Option<MemoryRange>,
    /// Resident main-thread stack allocation.
    pub main_stack: Option<MemoryRange>,
    /// Thread-local storage allocation.
    pub tls: Option<MemoryRange>,
    /// Process IPC-buffer allocation.
    pub ipc: Option<MemoryRange>,
    /// Guest-visible GPU mapping reservation.
    pub gpu: Option<MemoryRange>,
}

/// Resource quantities that must be charged before the process is runnable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessMemoryCharges {
    /// Static-code bytes.
    pub static_code_bytes: u64,
    /// Main-stack bytes.
    pub stack_bytes: u64,
    /// TLS bytes.
    pub tls_bytes: u64,
    /// IPC-buffer bytes.
    pub ipc_bytes: u64,
    /// GPU reservation bytes.
    pub gpu_bytes: u64,
    /// NPDM system-resource heap bytes charged to the System pool.
    pub system_resource_bytes: u64,
}

/// Validated process layout created from NPDM metadata and explicit ASLR selections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessAddressSpaceLayout {
    process_id: u64,
    guest_size: u64,
    guest_memory: GuestMemoryLayout,
    charges: ProcessMemoryCharges,
}

impl ProcessAddressSpaceLayout {
    /// Validates selected ranges and produces the memory layout consumed by the kernel.
    ///
    /// This routine does not invent virtual addresses, perform ASLR, load code,
    /// or authenticate ACID. Address-space bounds must be selected by the loader.
    pub fn build(
        npdm: &NpdmInfo,
        process_id: u64,
        guest_size: u64,
        regions: AslrSelectedRegions,
    ) -> Result<Self, NpdmError> {
        if process_id == 0 {
            return Err(NpdmError::InvalidProcessId);
        }
        if guest_size == 0 || guest_size > MAX_GUEST_ADDRESS_SPACE {
            return Err(NpdmError::InvalidGuestSize { guest_size });
        }

        validate_optional_range(regions.heap_region, guest_size, "heap")?;
        validate_optional_range(regions.stack_region, guest_size, "stack window")?;
        validate_optional_range(regions.alias_region, guest_size, "alias window")?;
        validate_optional_range(regions.static_code, guest_size, "static code")?;
        validate_optional_range(regions.main_stack, guest_size, "main stack")?;
        validate_optional_range(regions.tls, guest_size, "TLS")?;
        validate_optional_range(regions.ipc, guest_size, "IPC")?;
        validate_optional_range(regions.gpu, guest_size, "GPU")?;

        let selected_regions = [
            ("heap", regions.heap_region),
            ("stack window", regions.stack_region),
            ("alias window", regions.alias_region),
            ("static code", regions.static_code),
            ("main stack", regions.main_stack),
            ("TLS", regions.tls),
            ("IPC", regions.ipc),
            ("GPU", regions.gpu),
        ];
        for (index, (left_name, left)) in selected_regions.iter().enumerate() {
            let Some(left) = left else { continue };
            for (right_name, right) in selected_regions.iter().skip(index + 1) {
                let Some(right) = right else { continue };
                if ranges_overlap_u64(
                    left.base_address,
                    left.base_address + left.size,
                    right.base_address,
                    right.base_address + right.size,
                ) {
                    return Err(NpdmError::OverlappingProcessRegions {
                        left: left_name,
                        right: right_name,
                    });
                }
            }
        }

        if let Some(stack) = regions.main_stack
            && u64::from(npdm.main_thread_stack_size) > stack.size
        {
            return Err(NpdmError::MainStackTooSmall {
                requested: u64::from(npdm.main_thread_stack_size),
                selected: stack.size,
            });
        }

        let charges = ProcessMemoryCharges {
            static_code_bytes: range_size(regions.static_code),
            stack_bytes: range_size(regions.main_stack),
            tls_bytes: range_size(regions.tls),
            ipc_bytes: range_size(regions.ipc),
            gpu_bytes: range_size(regions.gpu),
            system_resource_bytes: u64::from(npdm.system_resource_size),
        };
        Ok(Self {
            process_id,
            guest_size,
            guest_memory: GuestMemoryLayout {
                process_id: Some(process_id),
                heap_region: regions.heap_region,
                stack_region: regions.stack_region,
                alias_region: regions.alias_region,
            },
            charges,
        })
    }

    /// Returns the process identity that owns this layout.
    pub const fn process_id(&self) -> u64 {
        self.process_id
    }

    /// Returns the configured guest address-space size.
    pub const fn guest_size(&self) -> u64 {
        self.guest_size
    }

    /// Returns the GuestMemoryLayout consumed by the memory subsystem.
    pub const fn guest_memory_layout(&self) -> GuestMemoryLayout {
        self.guest_memory
    }

    /// Returns the initial resource charges derived from the selected regions.
    pub const fn memory_charges(&self) -> ProcessMemoryCharges {
        self.charges
    }
}

/// NPDM parsing or process-layout construction failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NpdmError {
    /// META is shorter than its fixed header.
    TruncatedMeta {
        /// Actual number of bytes present in the input.
        actual: usize,
        /// Required size of the fixed META header.
        required: usize,
    },
    /// A required descriptor is absent, truncated, or outside the file.
    InvalidSectionRange {
        /// Descriptor whose file range is invalid.
        section: &'static str,
        /// Declared absolute file offset of the descriptor.
        offset: u32,
        /// Declared descriptor size in bytes.
        size: u32,
    },
    /// An offset or length field is unavailable.
    TruncatedField {
        /// Absolute byte offset of the truncated field.
        offset: usize,
        /// Number of bytes required by the field.
        size: usize,
    },
    /// A descriptor magic is invalid.
    InvalidMagic {
        /// Descriptor whose magic did not match.
        section: &'static str,
    },
    /// A descriptor offset violates its required alignment.
    MisalignedSection {
        /// Descriptor whose offset is misaligned.
        section: &'static str,
        /// Declared absolute file offset.
        offset: usize,
        /// Required byte alignment.
        alignment: usize,
    },
    /// ACID and ACI0 overlap in the NPDM file.
    OverlappingSections,
    /// An ACI0 child subsection lies outside the parent descriptor.
    InvalidSubsectionRange {
        /// ACI0 child subsection whose range is invalid.
        section: &'static str,
        /// Declared offset relative to the beginning of ACI0.
        offset: u32,
        /// Declared subsection size in bytes.
        size: u32,
    },
    /// Process ID zero is reserved.
    InvalidProcessId,
    /// Guest size is unsupported by this 4 GiB memory backend.
    InvalidGuestSize {
        /// Requested guest address-space size in bytes.
        guest_size: u64,
    },
    /// A selected region is empty, unaligned, overflowing, or outside guest memory.
    InvalidProcessRegion {
        /// Name of the rejected process region.
        region: &'static str,
    },
    /// Two selected process address-space regions overlap.
    OverlappingProcessRegions {
        /// Name of the first overlapping region.
        left: &'static str,
        /// Name of the second overlapping region.
        right: &'static str,
    },
    /// The selected main stack is smaller than the NPDM requirement.
    MainStackTooSmall {
        /// Main-thread stack size required by META.
        requested: u64,
        /// Size of the selected resident main stack.
        selected: u64,
    },
}

impl fmt::Display for NpdmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedMeta { actual, required } => {
                write!(f, "NPDM META header is {actual} bytes; {required} required")
            }
            Self::InvalidSectionRange {
                section,
                offset,
                size,
            } => {
                write!(f, "NPDM {section} range {offset:#x}+{size:#x} is invalid")
            }
            Self::TruncatedField { offset, size } => {
                write!(f, "NPDM field {offset:#x}+{size:#x} is truncated")
            }
            Self::InvalidMagic { section } => write!(f, "NPDM {section} magic is invalid"),
            Self::MisalignedSection {
                section,
                offset,
                alignment,
            } => {
                write!(
                    f,
                    "NPDM {section} offset {offset:#x} is not aligned to {alignment:#x}"
                )
            }
            Self::OverlappingSections => f.write_str("NPDM ACID and ACI0 sections overlap"),
            Self::InvalidSubsectionRange {
                section,
                offset,
                size,
            } => {
                write!(f, "{section} subsection {offset:#x}+{size:#x} is invalid")
            }
            Self::InvalidProcessId => f.write_str("process ID zero is reserved"),
            Self::InvalidGuestSize { guest_size } => {
                write!(
                    f,
                    "guest size {guest_size:#x} exceeds the supported 4 GiB range"
                )
            }
            Self::InvalidProcessRegion { region } => {
                write!(f, "selected {region} region is invalid")
            }
            Self::OverlappingProcessRegions { left, right } => {
                write!(f, "selected {left} and {right} regions overlap")
            }
            Self::MainStackTooSmall {
                requested,
                selected,
            } => {
                write!(
                    f,
                    "main stack {selected:#x} is smaller than NPDM requirement {requested:#x}"
                )
            }
        }
    }
}

impl std::error::Error for NpdmError {}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, NpdmError> {
    let end = offset
        .checked_add(4)
        .ok_or(NpdmError::TruncatedField { offset, size: 4 })?;
    let bytes = data
        .get(offset..end)
        .ok_or(NpdmError::TruncatedField { offset, size: 4 })?;
    let array: [u8; 4] = bytes
        .try_into()
        .map_err(|_| NpdmError::TruncatedField { offset, size: 4 })?;
    Ok(u32::from_le_bytes(array))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, NpdmError> {
    let end = offset
        .checked_add(8)
        .ok_or(NpdmError::TruncatedField { offset, size: 8 })?;
    let bytes = data
        .get(offset..end)
        .ok_or(NpdmError::TruncatedField { offset, size: 8 })?;
    let array: [u8; 8] = bytes
        .try_into()
        .map_err(|_| NpdmError::TruncatedField { offset, size: 8 })?;
    Ok(u64::from_le_bytes(array))
}

fn checked_file_section(
    data: &[u8],
    name: &'static str,
    raw_offset: u32,
    raw_size: u32,
    minimum_size: usize,
) -> Result<NpdmSection, NpdmError> {
    let offset = usize::try_from(raw_offset).map_err(|_| NpdmError::InvalidSectionRange {
        section: name,
        offset: raw_offset,
        size: raw_size,
    })?;
    let size = usize::try_from(raw_size).map_err(|_| NpdmError::InvalidSectionRange {
        section: name,
        offset: raw_offset,
        size: raw_size,
    })?;
    let end = offset
        .checked_add(size)
        .ok_or(NpdmError::InvalidSectionRange {
            section: name,
            offset: raw_offset,
            size: raw_size,
        })?;
    if offset < NPDM_META_SIZE || size < minimum_size || end > data.len() {
        return Err(NpdmError::InvalidSectionRange {
            section: name,
            offset: raw_offset,
            size: raw_size,
        });
    }
    Ok(NpdmSection { offset, size })
}

fn read_aci0_subsection(
    aci0: &[u8],
    offset_field: usize,
    size_field: usize,
    name: &'static str,
) -> Result<Aci0Subsection, NpdmError> {
    let offset = read_u32(aci0, offset_field)?;
    let size = read_u32(aci0, size_field)?;
    if size == 0 {
        return Ok(Aci0Subsection { offset, size });
    }
    let end = u64::from(offset).checked_add(u64::from(size)).ok_or(
        NpdmError::InvalidSubsectionRange {
            section: name,
            offset,
            size,
        },
    )?;
    if offset < NPDM_ACI0_HEADER_SIZE as u32 || end > aci0.len() as u64 {
        return Err(NpdmError::InvalidSubsectionRange {
            section: name,
            offset,
            size,
        });
    }
    Ok(Aci0Subsection { offset, size })
}

fn ranges_overlap(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    a_start < b_end && b_start < a_end
}

fn ranges_overlap_u64(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

fn validate_optional_range(
    range: Option<MemoryRange>,
    guest_size: u64,
    name: &'static str,
) -> Result<(), NpdmError> {
    let Some(range) = range else { return Ok(()) };
    if range.size == 0
        || !range.base_address.is_multiple_of(0x1000)
        || !range.size.is_multiple_of(0x1000)
    {
        return Err(NpdmError::InvalidProcessRegion { region: name });
    }
    let Some(end) = range.base_address.checked_add(range.size) else {
        return Err(NpdmError::InvalidProcessRegion { region: name });
    };
    if end > guest_size {
        return Err(NpdmError::InvalidProcessRegion { region: name });
    }
    Ok(())
}

fn range_size(range: Option<MemoryRange>) -> u64 {
    range.map_or(0, |value| value.size)
}

#[cfg(test)]
mod tests {
    use super::{AslrSelectedRegions, NpdmError, NpdmInfo, ProcessAddressSpaceLayout};
    use std::error::Error;
    use switch1_memory::MemoryRange;

    fn put_u32(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn synthetic_npdm() -> Vec<u8> {
        let mut data = vec![0_u8; 0x140];
        data[0..4].copy_from_slice(b"META");
        data[0x0E] = 0x2A;
        data[0x0F] = 2;
        put_u32(&mut data, 0x14, 0x3000);
        put_u32(&mut data, 0x1C, 0x2000);
        data[0x20..0x24].copy_from_slice(b"TEST");
        put_u32(&mut data, 0x70, 0x100);
        put_u32(&mut data, 0x74, 0x40);
        put_u32(&mut data, 0x78, 0x80);
        put_u32(&mut data, 0x7C, 0x40);
        data[0x80..0x84].copy_from_slice(b"ACID");
        data[0x100..0x104].copy_from_slice(b"ACI0");
        data[0x110..0x118].copy_from_slice(&0x0100_0000_0000_0001_u64.to_le_bytes());
        data
    }

    #[test]
    fn parses_meta_and_aci0_without_claiming_acid_authentication() -> Result<(), Box<dyn Error>> {
        let parsed = NpdmInfo::parse(&synthetic_npdm())?;
        assert_eq!(parsed.main_thread_priority, 0x2A);
        assert_eq!(parsed.main_thread_core, 2);
        assert_eq!(parsed.system_resource_size, 0x3000);
        assert_eq!(parsed.main_thread_stack_size, 0x2000);
        assert_eq!(parsed.program_id, 0x0100_0000_0000_0001);
        assert_eq!(parsed.acid_section.offset, 0x80);
        assert_eq!(parsed.aci0_section.offset, 0x100);
        Ok(())
    }

    #[test]
    fn rejects_truncated_and_overlapping_npdm_sections() {
        assert!(matches!(
            NpdmInfo::parse(&[0_u8; 0x7F]),
            Err(NpdmError::TruncatedMeta { .. })
        ));
        let mut overlap = synthetic_npdm();
        put_u32(&mut overlap, 0x78, 0x120);
        put_u32(&mut overlap, 0x7C, 0x10);
        assert!(matches!(
            NpdmInfo::parse(&overlap),
            Err(NpdmError::OverlappingSections)
        ));
    }

    #[test]
    fn rejects_aci0_subsections_outside_parent() {
        let mut invalid = synthetic_npdm();
        put_u32(&mut invalid, 0x120, 0x3F);
        put_u32(&mut invalid, 0x124, 0x20);
        assert!(matches!(
            NpdmInfo::parse(&invalid),
            Err(NpdmError::InvalidSubsectionRange { .. })
        ));
    }

    #[test]
    fn builds_process_owned_layout_from_aslr_selection() -> Result<(), Box<dyn Error>> {
        let npdm = NpdmInfo::parse(&synthetic_npdm())?;
        let regions = AslrSelectedRegions {
            heap_region: Some(MemoryRange {
                base_address: 0x20_000,
                size: 0x20_000,
            }),
            stack_region: Some(MemoryRange {
                base_address: 0x80_000,
                size: 0x20_000,
            }),
            static_code: Some(MemoryRange {
                base_address: 0x10_000,
                size: 0x10_000,
            }),
            main_stack: Some(MemoryRange {
                base_address: 0x50_000,
                size: 0x4000,
            }),
            tls: Some(MemoryRange {
                base_address: 0x60_000,
                size: 0x1000,
            }),
            ipc: Some(MemoryRange {
                base_address: 0x70_000,
                size: 0x1000,
            }),
            ..AslrSelectedRegions::default()
        };
        let layout = ProcessAddressSpaceLayout::build(&npdm, 7, 0x0010_0000, regions)?;
        assert_eq!(layout.guest_memory_layout().process_id, Some(7));
        assert_eq!(layout.memory_charges().system_resource_bytes, 0x3000);
        assert_eq!(layout.memory_charges().stack_bytes, 0x4000);
        Ok(())
    }

    #[test]
    fn rejects_heap_and_mapping_windows_overlapping_resident_regions() -> Result<(), Box<dyn Error>>
    {
        let npdm = NpdmInfo::parse(&synthetic_npdm())?;
        let overlapping_heap = AslrSelectedRegions {
            heap_region: Some(MemoryRange {
                base_address: 0x10_000,
                size: 0x10_000,
            }),
            static_code: Some(MemoryRange {
                base_address: 0x18_000,
                size: 0x2000,
            }),
            ..AslrSelectedRegions::default()
        };
        assert!(matches!(
            ProcessAddressSpaceLayout::build(&npdm, 1, 0x0010_0000, overlapping_heap),
            Err(NpdmError::OverlappingProcessRegions { .. })
        ));

        let overlapping_windows = AslrSelectedRegions {
            stack_region: Some(MemoryRange {
                base_address: 0x20_000,
                size: 0x10_000,
            }),
            alias_region: Some(MemoryRange {
                base_address: 0x28_000,
                size: 0x1000,
            }),
            ..AslrSelectedRegions::default()
        };
        assert!(matches!(
            ProcessAddressSpaceLayout::build(&npdm, 1, 0x0010_0000, overlapping_windows),
            Err(NpdmError::OverlappingProcessRegions { .. })
        ));
        Ok(())
    }

    #[test]
    fn rejects_overlapping_resident_regions_and_short_main_stack() -> Result<(), Box<dyn Error>> {
        let npdm = NpdmInfo::parse(&synthetic_npdm())?;
        let overlapping = AslrSelectedRegions {
            main_stack: Some(MemoryRange {
                base_address: 0x10_000,
                size: 0x4000,
            }),
            static_code: Some(MemoryRange {
                base_address: 0x12_000,
                size: 0x4000,
            }),
            ..AslrSelectedRegions::default()
        };
        assert!(matches!(
            ProcessAddressSpaceLayout::build(&npdm, 1, 0x0010_0000, overlapping),
            Err(NpdmError::OverlappingProcessRegions { .. })
        ));

        let short_stack = AslrSelectedRegions {
            main_stack: Some(MemoryRange {
                base_address: 0x10_000,
                size: 0x1000,
            }),
            ..AslrSelectedRegions::default()
        };
        assert!(matches!(
            ProcessAddressSpaceLayout::build(&npdm, 1, 0x0010_0000, short_stack),
            Err(NpdmError::MainStackTooSmall { .. })
        ));
        Ok(())
    }
}
