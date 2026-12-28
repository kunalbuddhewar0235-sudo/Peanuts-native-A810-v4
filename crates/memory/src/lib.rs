//! Sparse, bounded guest memory for the Switch 1 emulator.
//!
//! The guest address space is capped at 4 GiB. Physical backing is allocated
//! lazily in 4 KiB pages, so creating a 4 GiB guest address space does not
//! reserve 4 GiB of host RAM.

#![forbid(unsafe_code)]

use core::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

/// Maximum supported guest address space (4 GiB).
pub const MAX_GUEST_ADDRESS_SPACE: u64 = 4 * 1024 * 1024 * 1024;
/// Guest page size in bytes.
pub const PAGE_SIZE: usize = 4096;
/// Number of pages described by one second-level page segment.
pub const PAGES_PER_SEGMENT: usize = 1024;

type Page = Arc<RwLock<Vec<u8>>>;
type Segment = Vec<Option<usize>>;
static EMPTY_BACKING_PAGE: OnceLock<Page> = OnceLock::new();

fn empty_backing_page() -> Page {
    EMPTY_BACKING_PAGE
        .get_or_init(|| Arc::new(RwLock::new(Vec::new())))
        .clone()
}
const NO_MAPPING: u32 = u32::MAX;
static NEXT_MEMORY_OBJECT_ID: AtomicU64 = AtomicU64::new(1);

fn allocate_memory_object_id() -> Result<u64, MemoryError> {
    NEXT_MEMORY_OBJECT_ID
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            value.checked_add(1)
        })
        .map_err(|_| MemoryError::AllocationFailed)
}

/// Modern Horizon memory-state values used by QueryMemory and page-table transitions.
pub const MEMORY_STATE_FREE: u32 = 0x0000_0000;
/// Normal heap pages (4.0.0+ state flags).
pub const MEMORY_STATE_HEAP: u32 = 0x037E_BD05;
/// Shared-memory mappings.
pub const MEMORY_STATE_SHARED: u32 = 0x0040_2006;
/// Legacy alias-region mapping state used by MapMemory on firmware 1.0.0.
pub const MEMORY_STATE_ALIAS: u32 = 0x0048_2907;
/// Modern stack mapping target for MapMemory (2.0.0+).
pub const MEMORY_STATE_STACK: u32 = 0x005C_3C0B;
/// Transfer-memory mapping for owner permissions equal to zero.
pub const MEMORY_STATE_TRANSFER_ISOLATED: u32 = 0x015C_3C0D;
/// Transfer-memory mapping for non-zero owner permissions.
pub const MEMORY_STATE_SHARED_TRANSFERRED: u32 = 0x005C_380E;
/// State flag permitting SetMemoryPermission.
pub const MEMORY_STATE_FLAG_CAN_REPROTECT: u32 = 1 << 8;
/// State flag permitting MapMemory to alias source pages.
pub const MEMORY_STATE_FLAG_CAN_ALIAS: u32 = 1 << 15;
/// State flag permitting CreateTransferMemory to borrow source pages.
pub const MEMORY_STATE_FLAG_CAN_TRANSFER: u32 = 1 << 17;
/// State flag permitting IPC map transfers with no special security attributes.
pub const MEMORY_STATE_FLAG_IPC_SEND_ALLOWED: u32 = 1 << 10;
/// State flag permitting IPC map transfers with both non-secure and non-device attributes.
pub const MEMORY_STATE_FLAG_IPC_SEND_ALLOWED_TYPE3: u32 = 1 << 11;
/// State flag permitting IPC map transfers with the non-secure attribute.
pub const MEMORY_STATE_FLAG_IPC_SEND_ALLOWED_TYPE1: u32 = 1 << 12;
/// Temporary IPC mapping state for standard buffers.
pub const MEMORY_STATE_IPC: u32 = 0x005C_3C0A;
/// Temporary IPC mapping state for non-secure buffers.
pub const MEMORY_STATE_NON_SECURE_IPC: u32 = 0x005C_3811;
/// Temporary IPC mapping state for non-device buffers.
pub const MEMORY_STATE_NON_DEVICE_IPC: u32 = 0x004C_2812;
/// State flag permitting SetMemoryAttribute.
pub const MEMORY_STATE_FLAG_CAN_CHANGE_ATTRIBUTE: u32 = 1 << 24;
/// State flag permitting MapMemory source use.
pub const MEMORY_STATE_FLAG_MAP_ALLOWED: u32 = 1 << 15;
/// State flag permitting CreateTransferMemory source use.
pub const MEMORY_STATE_FLAG_TRANSFER_ALLOWED: u32 = 1 << 17;

/// A half-open guest virtual-address range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRange {
    /// First address in the range.
    pub base_address: u64,
    /// Number of bytes in the range.
    pub size: u64,
}

impl MemoryRange {
    /// Returns true when the requested half-open range is entirely contained.
    pub fn contains(&self, address: u64, length: u64) -> bool {
        let Some(end) = address.checked_add(length) else {
            return false;
        };
        let Some(range_end) = self.base_address.checked_add(self.size) else {
            return false;
        };
        address >= self.base_address && end <= range_end
    }
}

/// Process-provided virtual-address regions used to validate memory SVC targets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GuestMemoryLayout {
    /// Owning Horizon process ID, when the loader has assigned one.
    ///
    /// The memory crate treats this as an opaque non-zero identifier; the
    /// kernel checks it against the active process when dispatching SVCs.
    pub process_id: Option<u64>,
    /// Heap reservation, when supplied by the process loader/NPDM.
    pub heap_region: Option<MemoryRange>,
    /// Stack region in which modern MapMemory destinations must reside.
    pub stack_region: Option<MemoryRange>,
    /// Legacy alias region, used only by pre-2.0.0 compatibility profiles.
    pub alias_region: Option<MemoryRange>,
}

/// Guest page access permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryPermissions(u8);

impl MemoryPermissions {
    /// Read access.
    pub const READ: Self = Self(1);
    /// Write access.
    pub const WRITE: Self = Self(2);
    /// Instruction execution access.
    pub const EXECUTE: Self = Self(4);
    /// Read, write, and execute access.
    pub const ALL: Self = Self(7);

    /// Constructs permissions from Horizon's low three permission bits.
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits & !7 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Returns the raw low three permission bits.
    pub const fn bits(self) -> u8 {
        self.0
    }

    const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }
}

/// Contiguous guest-memory metadata returned by a memory query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegionInfo {
    /// First address in the contiguous region.
    pub base_address: u64,
    /// Number of bytes in the contiguous region.
    pub size: u64,
    /// Low three R/W/X bits.
    pub permissions: MemoryPermissions,
    /// Horizon memory-attribute bits modeled by this memory implementation.
    pub attributes: u32,
    /// True when this region is a MapMemory alias destination.
    pub is_mapped_alias: bool,
    /// True when this region is the protected source of a MapMemory alias.
    pub is_protected_source: bool,
    /// True when this region is mapped from a shared-memory object.
    pub is_shared_memory: bool,
    /// True when this region is reserved by a live transfer-memory object.
    pub is_transfer_memory: bool,
    /// Full Horizon memory-state flags for this region.
    pub memory_state: u32,
}

/// Errors returned by guest-memory operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryError {
    /// The requested guest address-space size is zero or exceeds 4 GiB.
    InvalidGuestSize {
        /// Requested guest address-space size in bytes.
        requested: u64,
    },
    /// An address or range calculation overflowed.
    AddressOverflow,
    /// A requested range is outside the configured guest address space.
    OutOfBounds {
        /// Starting guest address of the rejected range.
        address: u64,
        /// Number of bytes requested.
        length: usize,
    },
    /// Host allocation for guest-memory metadata or a page failed.
    AllocationFailed,
    /// No page-aligned free range of the requested length remains.
    NoFreeRange {
        /// Requested number of bytes.
        length: usize,
    },
    /// An internal page-table invariant was violated.
    BackingStoreInvariant,
    /// The starting address of the requested range is not page aligned.
    UnalignedAddress {
        /// Rejected guest address.
        address: u64,
    },
    /// The requested range is not page aligned or has zero size.
    InvalidAlignment {
        /// Starting guest address of the rejected range.
        address: u64,
        /// Number of bytes in the rejected range.
        length: usize,
    },
    /// The requested access is not permitted for the range.
    PermissionDenied {
        /// Starting guest address of the denied access.
        address: u64,
        /// Number of bytes in the denied access.
        length: usize,
        /// Required R/W/X bits.
        required: u8,
    },
    /// A requested permission or attribute contains unsupported bits.
    InvalidPermission {
        /// Combined permission or attribute bits that were rejected.
        bits: u32,
    },
    /// A MapMemory source page has no physical backing.
    UnbackedPage {
        /// Address of the page without backing.
        address: u64,
    },
    /// The requested region transition does not match its current state.
    InvalidMemoryState {
        /// First address with a mismatched state.
        address: u64,
        /// Expected full Horizon memory-state value.
        expected: u32,
        /// Actual full Horizon memory-state value.
        actual: u32,
    },
    /// A mapping would replace an existing mapping or alias relationship.
    MappingConflict {
        /// Address at which the mapping conflict was detected.
        address: u64,
    },
    /// Source and destination mapping ranges overlap.
    OverlappingMapping {
        /// Requested destination address.
        destination: u64,
        /// Requested source address.
        source: u64,
        /// Requested mapping length.
        length: usize,
    },
}

impl fmt::Display for MemoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGuestSize { requested } => {
                write!(formatter, "invalid guest memory size: {requested} bytes")
            }
            Self::AddressOverflow => formatter.write_str("guest address range overflowed"),
            Self::OutOfBounds { address, length } => {
                write!(
                    formatter,
                    "guest range {address:#x}+{length:#x} is out of bounds"
                )
            }
            Self::AllocationFailed => {
                formatter.write_str("host allocation for guest memory failed")
            }
            Self::NoFreeRange { length } => {
                write!(
                    formatter,
                    "no free guest range of {length:#x} bytes is available"
                )
            }
            Self::BackingStoreInvariant => {
                formatter.write_str("guest-memory backing-store invariant was violated")
            }
            Self::UnalignedAddress { address } => {
                write!(formatter, "guest address {address:#x} is not page aligned")
            }
            Self::InvalidAlignment { address, length } => {
                write!(
                    formatter,
                    "guest range {address:#x}+{length:#x} has an invalid page-aligned size"
                )
            }
            Self::PermissionDenied {
                address,
                length,
                required,
            } => {
                write!(
                    formatter,
                    "guest range {address:#x}+{length:#x} lacks permission bits {required:#x}"
                )
            }
            Self::InvalidPermission { bits } => {
                write!(
                    formatter,
                    "guest permission or attribute bits {bits:#x} are unsupported"
                )
            }
            Self::UnbackedPage { address } => {
                write!(
                    formatter,
                    "MapMemory source page {address:#x} has no backing"
                )
            }
            Self::InvalidMemoryState {
                address,
                expected,
                actual,
            } => write!(
                formatter,
                "guest memory state at {address:#x} is {actual:#x}, expected {expected:#x}"
            ),
            Self::MappingConflict { address } => {
                write!(formatter, "guest mapping conflict at {address:#x}")
            }
            Self::OverlappingMapping {
                destination,
                source,
                length,
            } => {
                write!(
                    formatter,
                    "MapMemory ranges {destination:#x} and {source:#x} overlap for {length:#x} bytes"
                )
            }
        }
    }
}

impl std::error::Error for MemoryError {}

struct SharedMapping {
    shared: SharedMemory,
    address: u64,
}

struct TransferMapping {
    transfer: TransferMemory,
    address: u64,
}

/// Lazily backed guest address space, limited to 4 GiB.
///
/// The top-level directory and second-level page segments are allocated
/// fallibly. Individual 4 KiB pages are also allocated fallibly and only when
/// first written. Reads from uncommitted pages return zeroes.
pub struct GuestMemory {
    guest_size: u64,
    layout: GuestMemoryLayout,
    segments: Vec<Option<Segment>>,
    physical_pages: Vec<Page>,
    free_physical_pages: Vec<usize>,
    active_physical_pages: usize,
    page_permissions: Vec<u8>,
    page_attributes: Vec<u8>,
    page_mapping_source: Vec<u32>,
    page_mapping_destination: Vec<u32>,
    page_saved_permissions: Vec<u8>,
    page_shared_memory: Vec<u64>,
    page_transfer_memory: Vec<u64>,
    page_transfer_mapping: Vec<u64>,
    page_memory_state: Vec<u32>,
    shared_mappings: Vec<SharedMapping>,
    transfer_mappings: Vec<TransferMapping>,
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        for mapping in &self.shared_mappings {
            let _ = mapping.shared.active_mappings.try_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                |count| count.checked_sub(1),
            );
        }
        for mapping in &self.transfer_mappings {
            let _ = mapping.transfer.active_mappings.try_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                |count| count.checked_sub(1),
            );
        }
    }
}

/// A kernel-managed shared-memory object with page backing shared by address spaces.
#[derive(Clone)]
pub struct SharedMemory {
    id: u64,
    size: usize,
    pages: Arc<Vec<Page>>,
    owner_permissions: MemoryPermissions,
    remote_permissions: MemoryPermissions,
    active_mappings: Arc<AtomicUsize>,
}

impl SharedMemory {
    /// Creates a page-aligned shared-memory object with zero-filled backing pages.
    pub fn try_new(
        size: usize,
        owner_permissions: MemoryPermissions,
        remote_permissions: MemoryPermissions,
    ) -> Result<Self, MemoryError> {
        let size_u64 = u64::try_from(size).map_err(|_| MemoryError::AddressOverflow)?;
        if size == 0 || size_u64 > MAX_GUEST_ADDRESS_SPACE {
            return Err(MemoryError::InvalidGuestSize {
                requested: size_u64,
            });
        }
        if !size.is_multiple_of(PAGE_SIZE) {
            return Err(MemoryError::InvalidAlignment {
                address: 0,
                length: size,
            });
        }

        let page_count = size / PAGE_SIZE;
        let mut pages = Vec::new();
        pages
            .try_reserve_exact(page_count)
            .map_err(|_| MemoryError::AllocationFailed)?;
        for _ in 0..page_count {
            // Keep shared objects sparse: page contents are allocated only on first write.
            pages.push(Arc::new(RwLock::new(Vec::new())));
        }

        Ok(Self {
            id: allocate_memory_object_id()?,
            size,
            pages: Arc::new(pages),
            owner_permissions,
            remote_permissions,
            active_mappings: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Returns the object size in bytes.
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Returns permissions granted to the creating process.
    pub const fn owner_permissions(&self) -> MemoryPermissions {
        self.owner_permissions
    }

    /// Returns permissions available to other processes when mapped.
    pub const fn remote_permissions(&self) -> MemoryPermissions {
        self.remote_permissions
    }

    /// Returns the stable identity of this in-process memory object.
    pub const fn object_id(&self) -> u64 {
        self.id
    }

    /// Returns the number of active mappings across address spaces.
    pub fn mapping_count(&self) -> usize {
        self.active_mappings.load(Ordering::Relaxed)
    }
}

/// A transfer-memory capability retaining references to an existing guest range.
#[derive(Clone)]
pub struct TransferMemory {
    id: u64,
    address: u64,
    size: usize,
    pages: Arc<Vec<Page>>,
    original_permissions: Vec<u8>,
    permissions: MemoryPermissions,
    active_mappings: Arc<AtomicUsize>,
}

impl TransferMemory {
    /// Returns the transferred range size in bytes.
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Returns the maximum permissions granted by the transfer-memory object.
    pub const fn permissions(&self) -> MemoryPermissions {
        self.permissions
    }

    /// Returns the stable identity of this in-process memory object.
    pub const fn object_id(&self) -> u64 {
        self.id
    }

    /// Returns the number of retained backing pages.
    pub fn backing_pages(&self) -> usize {
        self.pages.len()
    }

    /// Returns the number of active mappings across address spaces.
    pub fn mapping_count(&self) -> usize {
        self.active_mappings.load(Ordering::Relaxed)
    }
}

impl GuestMemory {
    /// Creates a sparse guest address space of the requested size.
    ///
    /// The size must be non-zero and no greater than 4 GiB. It need not be
    /// page-aligned.
    pub fn try_new(guest_size: u64) -> Result<Self, MemoryError> {
        Self::try_new_with_layout(guest_size, GuestMemoryLayout::default())
    }

    /// Creates a sparse address space with explicitly supplied process virtual regions.
    ///
    /// Region bounds are supplied by the loader/NPDM; no synthetic stack or heap
    /// addresses are inferred by the memory subsystem.
    pub fn try_new_with_layout(
        guest_size: u64,
        layout: GuestMemoryLayout,
    ) -> Result<Self, MemoryError> {
        if guest_size == 0 || guest_size > MAX_GUEST_ADDRESS_SPACE {
            return Err(MemoryError::InvalidGuestSize {
                requested: guest_size,
            });
        }
        Self::validate_layout(guest_size, layout)?;

        let page_count = guest_size.div_ceil(PAGE_SIZE as u64);
        let segment_count_u64 = page_count.div_ceil(PAGES_PER_SEGMENT as u64);
        let segment_count =
            usize::try_from(segment_count_u64).map_err(|_| MemoryError::AllocationFailed)?;

        let page_count_usize =
            usize::try_from(page_count).map_err(|_| MemoryError::AllocationFailed)?;
        let mut segments = Vec::new();
        segments
            .try_reserve_exact(segment_count)
            .map_err(|_| MemoryError::AllocationFailed)?;
        segments.resize_with(segment_count, || None);

        let mut page_permissions = Vec::new();
        page_permissions
            .try_reserve_exact(page_count_usize)
            .map_err(|_| MemoryError::AllocationFailed)?;
        page_permissions.resize(page_count_usize, MemoryPermissions::ALL.bits());

        let mut page_attributes = Vec::new();
        page_attributes
            .try_reserve_exact(page_count_usize)
            .map_err(|_| MemoryError::AllocationFailed)?;
        page_attributes.resize(page_count_usize, 0);

        let mut page_mapping_source = Vec::new();
        page_mapping_source
            .try_reserve_exact(page_count_usize)
            .map_err(|_| MemoryError::AllocationFailed)?;
        page_mapping_source.resize(page_count_usize, NO_MAPPING);

        let mut page_mapping_destination = Vec::new();
        page_mapping_destination
            .try_reserve_exact(page_count_usize)
            .map_err(|_| MemoryError::AllocationFailed)?;
        page_mapping_destination.resize(page_count_usize, NO_MAPPING);

        let mut page_saved_permissions = Vec::new();
        page_saved_permissions
            .try_reserve_exact(page_count_usize)
            .map_err(|_| MemoryError::AllocationFailed)?;
        page_saved_permissions.resize(page_count_usize, 0);

        let mut page_shared_memory = Vec::new();
        page_shared_memory
            .try_reserve_exact(page_count_usize)
            .map_err(|_| MemoryError::AllocationFailed)?;
        page_shared_memory.resize(page_count_usize, 0);

        let mut page_transfer_memory = Vec::new();
        page_transfer_memory
            .try_reserve_exact(page_count_usize)
            .map_err(|_| MemoryError::AllocationFailed)?;
        page_transfer_memory.resize(page_count_usize, 0);

        let mut page_transfer_mapping = Vec::new();
        page_transfer_mapping
            .try_reserve_exact(page_count_usize)
            .map_err(|_| MemoryError::AllocationFailed)?;
        page_transfer_mapping.resize(page_count_usize, 0);

        let mut page_memory_state = Vec::new();
        page_memory_state
            .try_reserve_exact(page_count_usize)
            .map_err(|_| MemoryError::AllocationFailed)?;
        page_memory_state.resize(page_count_usize, MEMORY_STATE_FREE);

        Ok(Self {
            guest_size,
            layout,
            segments,
            physical_pages: Vec::new(),
            free_physical_pages: Vec::new(),
            active_physical_pages: 0,
            page_permissions,
            page_attributes,
            page_mapping_source,
            page_mapping_destination,
            page_saved_permissions,
            page_shared_memory,
            page_transfer_memory,
            page_transfer_mapping,
            page_memory_state,
            shared_mappings: Vec::new(),
            transfer_mappings: Vec::new(),
        })
    }

    fn validate_layout(guest_size: u64, layout: GuestMemoryLayout) -> Result<(), MemoryError> {
        if layout.process_id == Some(0) {
            return Err(MemoryError::InvalidMemoryState {
                address: 0,
                expected: 1,
                actual: 0,
            });
        }
        let ranges = [layout.heap_region, layout.stack_region, layout.alias_region];
        for (index, range) in ranges.iter().enumerate() {
            let Some(range) = range else {
                continue;
            };
            let end = range
                .base_address
                .checked_add(range.size)
                .ok_or(MemoryError::AddressOverflow)?;
            if range.size == 0
                || !range.base_address.is_multiple_of(PAGE_SIZE as u64)
                || !range.size.is_multiple_of(PAGE_SIZE as u64)
                || end > guest_size
            {
                return Err(MemoryError::InvalidAlignment {
                    address: range.base_address,
                    length: usize::try_from(range.size).unwrap_or(usize::MAX),
                });
            }
            for other in ranges.iter().skip(index + 1).flatten() {
                let other_end = other
                    .base_address
                    .checked_add(other.size)
                    .ok_or(MemoryError::AddressOverflow)?;
                if range.base_address < other_end && other.base_address < end {
                    return Err(MemoryError::MappingConflict {
                        address: other.base_address.max(range.base_address),
                    });
                }
            }
        }
        Ok(())
    }

    /// Returns the process-supplied address-space layout.
    pub const fn layout(&self) -> GuestMemoryLayout {
        self.layout
    }

    /// Returns the exact byte size of this guest address space.
    pub const fn guest_size(&self) -> u64 {
        self.guest_size
    }

    fn release_backing_pages(
        &mut self,
        first_page: usize,
        page_count: usize,
    ) -> Result<(), MemoryError> {
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(page_count)
            .map_err(|_| MemoryError::AllocationFailed)?;
        for offset in 0..page_count {
            let page = first_page + offset;
            let segment_index = page / PAGES_PER_SEGMENT;
            let page_index = page % PAGES_PER_SEGMENT;
            if let Some(frame) = self.segments[segment_index]
                .as_ref()
                .and_then(|segment| segment[page_index])
            {
                if frame >= self.physical_pages.len() {
                    return Err(MemoryError::BackingStoreInvariant);
                }
                frames.push((page, frame));
            }
        }
        let active_count = self
            .active_physical_pages
            .checked_sub(frames.len())
            .ok_or(MemoryError::BackingStoreInvariant)?;
        self.free_physical_pages
            .try_reserve(frames.len())
            .map_err(|_| MemoryError::AllocationFailed)?;

        for (page, frame) in frames {
            let segment_index = page / PAGES_PER_SEGMENT;
            let page_index = page % PAGES_PER_SEGMENT;
            let Some(segment) = self.segments[segment_index].as_mut() else {
                return Err(MemoryError::BackingStoreInvariant);
            };
            if segment[page_index] != Some(frame) {
                return Err(MemoryError::BackingStoreInvariant);
            }
            segment[page_index] = None;
            self.physical_pages[frame] = empty_backing_page();
            self.free_physical_pages.push(frame);
        }
        self.active_physical_pages = active_count;
        Ok(())
    }

    /// Reserves the highest available page-aligned range for a temporary mapping.
    ///
    /// The scan validates the complete range before changing any page metadata.
    /// It excludes committed pages, active mappings, and non-free Horizon states.
    pub fn reserve_highest_free_range(
        &mut self,
        length: usize,
        memory_state: u32,
    ) -> Result<u64, MemoryError> {
        if memory_state == MEMORY_STATE_FREE {
            return Err(MemoryError::InvalidMemoryState {
                address: 0,
                expected: 1,
                actual: memory_state,
            });
        }
        if length == 0 || !length.is_multiple_of(PAGE_SIZE) {
            return Err(MemoryError::InvalidAlignment { address: 0, length });
        }
        let page_count = length / PAGE_SIZE;
        let total_pages = usize::try_from(self.guest_size / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        if page_count > total_pages {
            return Err(MemoryError::NoFreeRange { length });
        }

        let mut end = total_pages;
        while end >= page_count {
            let start = end - page_count;
            let mut conflict = None;
            for page in (start..end).rev() {
                let segment_index = page / PAGES_PER_SEGMENT;
                let page_index = page % PAGES_PER_SEGMENT;
                let has_backing = self
                    .segments
                    .get(segment_index)
                    .and_then(Option::as_ref)
                    .and_then(|segment| segment.get(page_index))
                    .is_some_and(Option::is_some);
                if self.page_memory_state[page] != MEMORY_STATE_FREE
                    || has_backing
                    || self.page_mapping_source[page] != NO_MAPPING
                    || self.page_mapping_destination[page] != NO_MAPPING
                    || self.page_shared_memory[page] != 0
                    || self.page_transfer_memory[page] != 0
                    || self.page_transfer_mapping[page] != 0
                {
                    conflict = Some(page);
                    break;
                }
            }
            if let Some(page) = conflict {
                end = page;
            } else {
                self.page_memory_state[start..end].fill(memory_state);
                return Ok((start as u64) * PAGE_SIZE as u64);
            }
        }
        Err(MemoryError::NoFreeRange { length })
    }

    /// Reserves a free page-aligned range for a specific Horizon memory state.
    pub fn reserve_memory_state(
        &mut self,
        address: u64,
        length: usize,
        memory_state: u32,
    ) -> Result<(), MemoryError> {
        if memory_state == MEMORY_STATE_FREE {
            return Err(MemoryError::InvalidMemoryState {
                address,
                expected: MEMORY_STATE_FREE,
                actual: memory_state,
            });
        }
        self.validate_page_range(address, length)?;
        let first_page = usize::try_from(address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let page_count = length / PAGE_SIZE;
        for offset in 0..page_count {
            let page = first_page + offset;
            if self.page_memory_state[page] != MEMORY_STATE_FREE {
                return Err(MemoryError::InvalidMemoryState {
                    address: address + (offset * PAGE_SIZE) as u64,
                    expected: MEMORY_STATE_FREE,
                    actual: self.page_memory_state[page],
                });
            }
            let segment_index = page / PAGES_PER_SEGMENT;
            let page_index = page % PAGES_PER_SEGMENT;
            if self.segments[segment_index]
                .as_ref()
                .and_then(|segment| segment[page_index])
                .is_some()
                || self.page_mapping_source[page] != NO_MAPPING
                || self.page_mapping_destination[page] != NO_MAPPING
                || self.page_shared_memory[page] != 0
                || self.page_transfer_memory[page] != 0
                || self.page_transfer_mapping[page] != 0
            {
                return Err(MemoryError::MappingConflict {
                    address: address + (offset * PAGE_SIZE) as u64,
                });
            }
        }
        self.page_memory_state[first_page..first_page + page_count].fill(memory_state);
        Ok(())
    }

    /// Releases several reserved ranges as one metadata transaction.
    ///
    /// Every range is validated and all host metadata capacity is reserved
    /// before any page-table entry or accounting field is changed.
    pub fn release_memory_states_atomic(
        &mut self,
        ranges: &[(u64, usize, u32)],
    ) -> Result<(), MemoryError> {
        if ranges.is_empty() {
            return Ok(());
        }

        let mut frame_count = 0_usize;
        for (index, (address, length, expected_state)) in ranges.iter().copied().enumerate() {
            if expected_state == MEMORY_STATE_FREE {
                return Err(MemoryError::InvalidMemoryState {
                    address,
                    expected: 1,
                    actual: expected_state,
                });
            }
            self.validate_page_range(address, length)?;
            let end = address
                .checked_add(length as u64)
                .ok_or(MemoryError::AddressOverflow)?;
            for (other_address, other_length, _) in ranges.iter().take(index).copied() {
                let other_end = other_address
                    .checked_add(other_length as u64)
                    .ok_or(MemoryError::AddressOverflow)?;
                if address < other_end && other_address < end {
                    return Err(MemoryError::MappingConflict {
                        address: address.max(other_address),
                    });
                }
            }

            let mut page_address = address;
            while page_address < end {
                let page = usize::try_from(page_address / PAGE_SIZE as u64)
                    .map_err(|_| MemoryError::AddressOverflow)?;
                if self.page_memory_state[page] != expected_state {
                    return Err(MemoryError::InvalidMemoryState {
                        address: page_address,
                        expected: expected_state,
                        actual: self.page_memory_state[page],
                    });
                }
                if self.page_mapping_source[page] != NO_MAPPING
                    || self.page_mapping_destination[page] != NO_MAPPING
                    || self.page_shared_memory[page] != 0
                    || self.page_transfer_memory[page] != 0
                    || self.page_transfer_mapping[page] != 0
                {
                    return Err(MemoryError::MappingConflict {
                        address: page_address,
                    });
                }
                let segment_index = page / PAGES_PER_SEGMENT;
                let page_index = page % PAGES_PER_SEGMENT;
                if let Some(frame) = self.segments[segment_index]
                    .as_ref()
                    .and_then(|segment| segment[page_index])
                {
                    if frame >= self.physical_pages.len() {
                        return Err(MemoryError::BackingStoreInvariant);
                    }
                    frame_count = frame_count
                        .checked_add(1)
                        .ok_or(MemoryError::BackingStoreInvariant)?;
                }
                page_address = page_address
                    .checked_add(PAGE_SIZE as u64)
                    .ok_or(MemoryError::AddressOverflow)?;
            }
        }

        let new_active_count = self
            .active_physical_pages
            .checked_sub(frame_count)
            .ok_or(MemoryError::BackingStoreInvariant)?;
        self.free_physical_pages
            .try_reserve(frame_count)
            .map_err(|_| MemoryError::AllocationFailed)?;

        for (address, length, _) in ranges.iter().copied() {
            let end = address + length as u64;
            let mut page_address = address;
            while page_address < end {
                let page = (page_address / PAGE_SIZE as u64) as usize;
                let segment_index = page / PAGES_PER_SEGMENT;
                let page_index = page % PAGES_PER_SEGMENT;
                if let Some(segment) = self.segments[segment_index].as_mut() {
                    if let Some(frame) = segment[page_index] {
                        segment[page_index] = None;
                        self.physical_pages[frame] = empty_backing_page();
                        self.free_physical_pages.push(frame);
                    }
                }
                self.page_permissions[page] = MemoryPermissions::ALL.bits();
                self.page_attributes[page] = 0;
                self.page_saved_permissions[page] = 0;
                self.page_memory_state[page] = MEMORY_STATE_FREE;
                page_address += PAGE_SIZE as u64;
            }
        }
        self.active_physical_pages = new_active_count;
        Ok(())
    }

    /// Releases a range only when all pages still have the expected memory state.
    pub fn release_memory_state(
        &mut self,
        address: u64,
        length: usize,
        expected_state: u32,
    ) -> Result<(), MemoryError> {
        self.validate_page_range(address, length)?;
        let first_page = usize::try_from(address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let page_count = length / PAGE_SIZE;
        for offset in 0..page_count {
            let page = first_page + offset;
            if self.page_memory_state[page] != expected_state {
                return Err(MemoryError::InvalidMemoryState {
                    address: address + (offset * PAGE_SIZE) as u64,
                    expected: expected_state,
                    actual: self.page_memory_state[page],
                });
            }
            if self.page_mapping_source[page] != NO_MAPPING
                || self.page_mapping_destination[page] != NO_MAPPING
                || self.page_shared_memory[page] != 0
                || self.page_transfer_memory[page] != 0
                || self.page_transfer_mapping[page] != 0
            {
                return Err(MemoryError::MappingConflict {
                    address: address + (offset * PAGE_SIZE) as u64,
                });
            }
        }
        self.release_backing_pages(first_page, page_count)?;
        self.page_memory_state[first_page..first_page + page_count].fill(MEMORY_STATE_FREE);
        self.page_permissions[first_page..first_page + page_count]
            .fill(MemoryPermissions::ALL.bits());
        self.page_attributes[first_page..first_page + page_count].fill(0);
        self.page_saved_permissions[first_page..first_page + page_count].fill(0);
        Ok(())
    }

    /// Resizes a reserved range atomically, releasing its tail or reserving new free pages.
    pub fn resize_memory_state(
        &mut self,
        address: u64,
        old_length: usize,
        new_length: usize,
        memory_state: u32,
    ) -> Result<(), MemoryError> {
        if !old_length.is_multiple_of(PAGE_SIZE) || !new_length.is_multiple_of(PAGE_SIZE) {
            return Err(MemoryError::InvalidAlignment {
                address,
                length: new_length,
            });
        }
        if old_length == 0 {
            self.checked_end(address, 0)?;
        } else {
            self.validate_page_range(address, old_length)?;
        }
        if new_length == 0 {
            self.checked_end(address, 0)?;
        } else {
            self.validate_page_range(address, new_length)?;
        }
        let first_page = usize::try_from(address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let old_pages = old_length / PAGE_SIZE;
        let new_pages = new_length / PAGE_SIZE;
        if new_pages > old_pages {
            for offset in old_pages..new_pages {
                let page = first_page + offset;
                if self.page_memory_state[page] != MEMORY_STATE_FREE {
                    return Err(MemoryError::InvalidMemoryState {
                        address: address + (offset * PAGE_SIZE) as u64,
                        expected: MEMORY_STATE_FREE,
                        actual: self.page_memory_state[page],
                    });
                }
                let segment_index = page / PAGES_PER_SEGMENT;
                let page_index = page % PAGES_PER_SEGMENT;
                if self.segments[segment_index]
                    .as_ref()
                    .and_then(|segment| segment[page_index])
                    .is_some()
                    || self.page_mapping_source[page] != NO_MAPPING
                    || self.page_mapping_destination[page] != NO_MAPPING
                    || self.page_shared_memory[page] != 0
                    || self.page_transfer_memory[page] != 0
                    || self.page_transfer_mapping[page] != 0
                {
                    return Err(MemoryError::MappingConflict {
                        address: address + (offset * PAGE_SIZE) as u64,
                    });
                }
            }
        } else if old_pages > new_pages {
            for offset in new_pages..old_pages {
                let page = first_page + offset;
                if self.page_memory_state[page] != memory_state {
                    return Err(MemoryError::InvalidMemoryState {
                        address: address + (offset * PAGE_SIZE) as u64,
                        expected: memory_state,
                        actual: self.page_memory_state[page],
                    });
                }
                if self.page_mapping_source[page] != NO_MAPPING
                    || self.page_mapping_destination[page] != NO_MAPPING
                    || self.page_shared_memory[page] != 0
                    || self.page_transfer_memory[page] != 0
                    || self.page_transfer_mapping[page] != 0
                {
                    return Err(MemoryError::MappingConflict {
                        address: address + (offset * PAGE_SIZE) as u64,
                    });
                }
            }
        }
        if old_pages > new_pages {
            self.release_backing_pages(first_page + new_pages, old_pages - new_pages)?;
        }
        for offset in new_pages..old_pages {
            let page = first_page + offset;
            self.page_memory_state[page] = MEMORY_STATE_FREE;
            self.page_permissions[page] = MemoryPermissions::ALL.bits();
            self.page_attributes[page] = 0;
            self.page_saved_permissions[page] = 0;
        }
        for offset in old_pages..new_pages {
            self.page_memory_state[first_page + offset] = memory_state;
        }
        Ok(())
    }

    /// Returns the configured guest address-space size in bytes.
    pub const fn guest_size(&self) -> u64 {
        self.guest_size
    }

    /// Returns the number of physically backed 4 KiB pages.
    pub fn resident_pages(&self) -> usize {
        self.active_physical_pages
    }

    /// Returns the number of guest virtual pages that alias an existing frame.
    pub fn mapped_alias_pages(&self) -> usize {
        self.page_mapping_source
            .iter()
            .filter(|source| **source != NO_MAPPING)
            .count()
    }

    /// Reads bytes from guest memory. Uncommitted pages read as zeroes.
    pub fn read(&self, address: u64, output: &mut [u8]) -> Result<(), MemoryError> {
        self.read_with_permission(address, output, MemoryPermissions::READ)
    }

    /// Fetches one little-endian instruction word using execute permission.
    pub fn fetch_u32(&self, address: u64) -> Result<u32, MemoryError> {
        let mut bytes = [0; 4];
        self.read_with_permission(address, &mut bytes, MemoryPermissions::EXECUTE)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn read_with_permission(
        &self,
        address: u64,
        output: &mut [u8],
        required: MemoryPermissions,
    ) -> Result<(), MemoryError> {
        let end = self.checked_end(address, output.len())?;
        self.check_permissions(address, output.len(), required)?;
        let mut current = address;
        let mut output_offset = 0;

        while current < end {
            let page_number = usize::try_from(current / PAGE_SIZE as u64)
                .map_err(|_| MemoryError::AddressOverflow)?;
            let page_offset = (current % PAGE_SIZE as u64) as usize;
            let count = (PAGE_SIZE - page_offset).min(output.len() - output_offset);
            let segment_index = page_number / PAGES_PER_SEGMENT;
            let page_index = page_number % PAGES_PER_SEGMENT;

            let backing = self
                .segments
                .get(segment_index)
                .and_then(Option::as_ref)
                .and_then(|segment| segment.get(page_index))
                .and_then(|frame| *frame)
                .and_then(|frame| self.physical_pages.get(frame));

            if let Some(page) = backing {
                let data = page
                    .read()
                    .map_err(|_| MemoryError::BackingStoreInvariant)?;
                if data.is_empty() {
                    output[output_offset..output_offset + count].fill(0);
                } else {
                    output[output_offset..output_offset + count]
                        .copy_from_slice(&data[page_offset..page_offset + count]);
                }
            } else {
                output[output_offset..output_offset + count].fill(0);
            }

            current += count as u64;
            output_offset += count;
        }

        Ok(())
    }

    /// Writes bytes to guest memory.
    ///
    /// All missing pages touched by this write are allocated before guest
    /// bytes are modified. An allocation failure therefore cannot leave a
    /// partially applied write.
    pub fn write(&mut self, address: u64, input: &[u8]) -> Result<(), MemoryError> {
        let end = self.checked_end(address, input.len())?;
        self.check_permissions(address, input.len(), MemoryPermissions::WRITE)?;
        if input.is_empty() {
            return Ok(());
        }

        let first_page = usize::try_from(address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let last_page = usize::try_from((end - 1) / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let pages_touched = last_page - first_page + 1;

        let first_segment = first_page / PAGES_PER_SEGMENT;
        let last_segment = last_page / PAGES_PER_SEGMENT;
        for segment_slot in self
            .segments
            .iter_mut()
            .take(last_segment + 1)
            .skip(first_segment)
        {
            if segment_slot.is_none() {
                let mut segment = Vec::new();
                segment
                    .try_reserve_exact(PAGES_PER_SEGMENT)
                    .map_err(|_| MemoryError::AllocationFailed)?;
                segment.resize_with(PAGES_PER_SEGMENT, || None);
                *segment_slot = Some(segment);
            }
        }

        let mut pending_pages: Vec<(usize, usize, Page)> = Vec::new();
        pending_pages
            .try_reserve_exact(pages_touched)
            .map_err(|_| MemoryError::AllocationFailed)?;
        let mut pending_shared_pages: Vec<(usize, Vec<u8>)> = Vec::new();
        pending_shared_pages
            .try_reserve_exact(pages_touched)
            .map_err(|_| MemoryError::AllocationFailed)?;

        for page_number in first_page..=last_page {
            let segment_index = page_number / PAGES_PER_SEGMENT;
            let page_index = page_number % PAGES_PER_SEGMENT;
            let already_backed = self.segments[segment_index]
                .as_ref()
                .and_then(|segment| segment.get(page_index))
                .is_some_and(Option::is_some);

            if !already_backed {
                let mut page = Vec::new();
                page.try_reserve_exact(PAGE_SIZE)
                    .map_err(|_| MemoryError::AllocationFailed)?;
                page.resize(PAGE_SIZE, 0);
                pending_pages.push((segment_index, page_index, Arc::new(RwLock::new(page))));
            } else {
                let frame = self.segments[segment_index]
                    .as_ref()
                    .and_then(|segment| segment[page_index])
                    .ok_or(MemoryError::BackingStoreInvariant)?;
                let backing = self
                    .physical_pages
                    .get(frame)
                    .ok_or(MemoryError::BackingStoreInvariant)?;
                if backing
                    .read()
                    .map_err(|_| MemoryError::BackingStoreInvariant)?
                    .is_empty()
                    && !pending_shared_pages
                        .iter()
                        .any(|(pending_frame, _)| *pending_frame == frame)
                {
                    let mut page = Vec::new();
                    page.try_reserve_exact(PAGE_SIZE)
                        .map_err(|_| MemoryError::AllocationFailed)?;
                    page.resize(PAGE_SIZE, 0);
                    pending_shared_pages.push((frame, page));
                }
            }
        }

        let new_frame_count = pending_pages
            .len()
            .saturating_sub(self.free_physical_pages.len());
        self.physical_pages
            .try_reserve_exact(new_frame_count)
            .map_err(|_| MemoryError::AllocationFailed)?;
        let new_active_count = self
            .active_physical_pages
            .checked_add(pending_pages.len())
            .ok_or(MemoryError::AllocationFailed)?;

        for (segment_index, page_index, page) in pending_pages {
            let frame_index = if let Some(reusable) = self.free_physical_pages.pop() {
                self.physical_pages[reusable] = page;
                reusable
            } else {
                let frame_index = self.physical_pages.len();
                self.physical_pages.push(page);
                frame_index
            };
            let Some(segment) = self.segments[segment_index].as_mut() else {
                return Err(MemoryError::BackingStoreInvariant);
            };
            segment[page_index] = Some(frame_index);
        }
        self.active_physical_pages = new_active_count;
        for (frame, data) in pending_shared_pages {
            let backing = self
                .physical_pages
                .get(frame)
                .ok_or(MemoryError::BackingStoreInvariant)?;
            let mut page = backing
                .write()
                .map_err(|_| MemoryError::BackingStoreInvariant)?;
            if page.is_empty() {
                *page = data;
            }
        }

        let mut current = address;
        let mut input_offset = 0;
        while current < end {
            let page_number = usize::try_from(current / PAGE_SIZE as u64)
                .map_err(|_| MemoryError::AddressOverflow)?;
            let page_offset = (current % PAGE_SIZE as u64) as usize;
            let count = (PAGE_SIZE - page_offset).min(input.len() - input_offset);
            let segment_index = page_number / PAGES_PER_SEGMENT;
            let page_index = page_number % PAGES_PER_SEGMENT;

            let frame_index = self.segments[segment_index]
                .as_ref()
                .and_then(|segment| segment[page_index])
                .ok_or(MemoryError::BackingStoreInvariant)?;
            let page = self
                .physical_pages
                .get(frame_index)
                .ok_or(MemoryError::BackingStoreInvariant)?;
            let mut data = page
                .write()
                .map_err(|_| MemoryError::BackingStoreInvariant)?;
            data[page_offset..page_offset + count]
                .copy_from_slice(&input[input_offset..input_offset + count]);

            current += count as u64;
            input_offset += count;
        }

        Ok(())
    }

    /// Reads one little-endian byte.
    pub fn read_u8(&self, address: u64) -> Result<u8, MemoryError> {
        let mut bytes = [0; 1];
        self.read(address, &mut bytes)?;
        Ok(bytes[0])
    }

    /// Reads one little-endian 16-bit halfword.
    pub fn read_u16(&self, address: u64) -> Result<u16, MemoryError> {
        let mut bytes = [0; 2];
        self.read(address, &mut bytes)?;
        Ok(u16::from_le_bytes(bytes))
    }

    /// Reads one little-endian 32-bit word.
    pub fn read_u32(&self, address: u64) -> Result<u32, MemoryError> {
        let mut bytes = [0; 4];
        self.read(address, &mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    /// Reads one little-endian 64-bit word.
    pub fn read_u64(&self, address: u64) -> Result<u64, MemoryError> {
        let mut bytes = [0; 8];
        self.read(address, &mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Writes one little-endian byte.
    pub fn write_u8(&mut self, address: u64, value: u8) -> Result<(), MemoryError> {
        self.write(address, &[value])
    }

    /// Writes one little-endian 16-bit halfword.
    pub fn write_u16(&mut self, address: u64, value: u16) -> Result<(), MemoryError> {
        self.write(address, &value.to_le_bytes())
    }

    /// Writes one little-endian 32-bit word.
    pub fn write_u32(&mut self, address: u64, value: u32) -> Result<(), MemoryError> {
        self.write(address, &value.to_le_bytes())
    }

    /// Writes one little-endian 64-bit word.
    pub fn write_u64(&mut self, address: u64, value: u64) -> Result<(), MemoryError> {
        self.write(address, &value.to_le_bytes())
    }

    /// Maps a page-aligned source range at a destination using shared physical frames.
    ///
    /// Source pages remain mapped but are protected with no access permissions.
    /// Destination pages reference the same frames, so writes through either
    /// mapping are coherent. The operation validates the entire range and
    /// allocates all missing destination page-table segments before mutation.
    pub fn map_memory(
        &mut self,
        destination: u64,
        source: u64,
        length: usize,
    ) -> Result<(), MemoryError> {
        self.validate_page_range(destination, length)?;
        self.validate_page_range(source, length)?;
        let destination_end = self.checked_end(destination, length)?;
        let source_end = self.checked_end(source, length)?;
        if destination < source_end && source < destination_end {
            return Err(MemoryError::OverlappingMapping {
                destination,
                source,
                length,
            });
        }

        let mapping_state = if let Some(stack_region) = self.layout.stack_region {
            if !stack_region.contains(destination, length as u64) {
                return Err(MemoryError::InvalidMemoryState {
                    address: destination,
                    expected: MEMORY_STATE_STACK,
                    actual: MEMORY_STATE_FREE,
                });
            }
            MEMORY_STATE_STACK
        } else if let Some(alias_region) = self.layout.alias_region {
            if !alias_region.contains(destination, length as u64) {
                return Err(MemoryError::InvalidMemoryState {
                    address: destination,
                    expected: MEMORY_STATE_ALIAS,
                    actual: MEMORY_STATE_FREE,
                });
            }
            MEMORY_STATE_ALIAS
        } else {
            MEMORY_STATE_STACK
        };
        let page_count = length / PAGE_SIZE;
        let source_first =
            usize::try_from(source / PAGE_SIZE as u64).map_err(|_| MemoryError::AddressOverflow)?;
        let destination_first = usize::try_from(destination / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;

        // Validate all source and destination pages before committing any alias.
        for offset in 0..page_count {
            let source_page = source_first + offset;
            let destination_page = destination_first + offset;
            let source_segment = source_page / PAGES_PER_SEGMENT;
            let source_index = source_page % PAGES_PER_SEGMENT;
            let destination_segment = destination_page / PAGES_PER_SEGMENT;
            let destination_index = destination_page % PAGES_PER_SEGMENT;

            let frame = self.segments[source_segment]
                .as_ref()
                .and_then(|segment| segment[source_index])
                .ok_or(MemoryError::UnbackedPage {
                    address: source + (offset * PAGE_SIZE) as u64,
                })?;
            if frame >= self.physical_pages.len() {
                return Err(MemoryError::BackingStoreInvariant);
            }
            if self.page_memory_state[source_page] & MEMORY_STATE_FLAG_CAN_ALIAS == 0
                || self.page_memory_state[source_page] & MEMORY_STATE_FLAG_CAN_REPROTECT == 0
            {
                return Err(MemoryError::InvalidMemoryState {
                    address: source + (offset * PAGE_SIZE) as u64,
                    expected: MEMORY_STATE_FLAG_CAN_ALIAS | MEMORY_STATE_FLAG_CAN_REPROTECT,
                    actual: self.page_memory_state[source_page],
                });
            }
            if self.page_mapping_source[source_page] != NO_MAPPING
                || self.page_mapping_destination[source_page] != NO_MAPPING
                || self.page_mapping_source[destination_page] != NO_MAPPING
                || self.page_mapping_destination[destination_page] != NO_MAPPING
                || self.page_shared_memory[source_page] != 0
                || self.page_shared_memory[destination_page] != 0
                || self.page_transfer_memory[source_page] != 0
                || self.page_transfer_memory[destination_page] != 0
                || self.page_transfer_mapping[source_page] != 0
                || self.page_transfer_mapping[destination_page] != 0
            {
                return Err(MemoryError::MappingConflict {
                    address: source + (offset * PAGE_SIZE) as u64,
                });
            }
            let destination_frame = self.segments[destination_segment]
                .as_ref()
                .and_then(|segment| segment[destination_index]);
            if destination_frame.is_some()
                || self.page_memory_state[destination_page] != MEMORY_STATE_FREE
            {
                return Err(MemoryError::MappingConflict {
                    address: destination + (offset * PAGE_SIZE) as u64,
                });
            }
        }

        let first_destination_segment = destination_first / PAGES_PER_SEGMENT;
        let last_destination_segment = (destination_first + page_count - 1) / PAGES_PER_SEGMENT;
        let mut pending_segments: Vec<(usize, Segment)> = Vec::new();
        pending_segments
            .try_reserve_exact(last_destination_segment - first_destination_segment + 1)
            .map_err(|_| MemoryError::AllocationFailed)?;

        for (segment_index, segment_slot) in self
            .segments
            .iter()
            .enumerate()
            .take(last_destination_segment + 1)
            .skip(first_destination_segment)
        {
            if segment_slot.is_none() {
                let mut segment = Vec::new();
                segment
                    .try_reserve_exact(PAGES_PER_SEGMENT)
                    .map_err(|_| MemoryError::AllocationFailed)?;
                segment.resize_with(PAGES_PER_SEGMENT, || None);
                pending_segments.push((segment_index, segment));
            }
        }

        // Commit newly allocated page-table segments. No fallible work remains.
        for (segment_index, segment) in pending_segments {
            self.segments[segment_index] = Some(segment);
        }

        for offset in 0..page_count {
            let source_page = source_first + offset;
            let destination_page = destination_first + offset;
            let source_segment = source_page / PAGES_PER_SEGMENT;
            let source_index = source_page % PAGES_PER_SEGMENT;
            let destination_segment = destination_page / PAGES_PER_SEGMENT;
            let destination_index = destination_page % PAGES_PER_SEGMENT;
            let frame = self.segments[source_segment]
                .as_ref()
                .and_then(|segment| segment[source_index])
                .ok_or(MemoryError::BackingStoreInvariant)?;

            let source_permissions = self.page_permissions[source_page];
            let source_attributes = self.page_attributes[source_page];

            self.segments[destination_segment]
                .as_mut()
                .ok_or(MemoryError::BackingStoreInvariant)?[destination_index] = Some(frame);
            self.page_permissions[destination_page] = source_permissions;
            self.page_attributes[destination_page] = source_attributes;
            self.page_memory_state[destination_page] = mapping_state;
            self.page_mapping_source[destination_page] = source_page as u32;
            self.page_mapping_destination[source_page] = destination_page as u32;
            self.page_saved_permissions[source_page] = source_permissions;
            self.page_permissions[source_page] = 0;
            self.page_attributes[source_page] |= 0x01;
        }

        Ok(())
    }

    /// Unmaps a full or partial destination range created by map_memory.
    ///
    /// Every destination page must still reference the corresponding source
    /// page from the original mapping. Source permissions are restored and the
    /// destination page-table entries are removed.
    pub fn unmap_memory(
        &mut self,
        destination: u64,
        source: u64,
        length: usize,
    ) -> Result<(), MemoryError> {
        self.validate_page_range(destination, length)?;
        self.validate_page_range(source, length)?;
        let destination_end = self.checked_end(destination, length)?;
        let source_end = self.checked_end(source, length)?;
        if destination < source_end && source < destination_end {
            return Err(MemoryError::OverlappingMapping {
                destination,
                source,
                length,
            });
        }

        let page_count = length / PAGE_SIZE;
        let source_first =
            usize::try_from(source / PAGE_SIZE as u64).map_err(|_| MemoryError::AddressOverflow)?;
        let destination_first = usize::try_from(destination / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;

        for offset in 0..page_count {
            let source_page = source_first + offset;
            let destination_page = destination_first + offset;
            if !matches!(
                self.page_memory_state[destination_page],
                MEMORY_STATE_STACK | MEMORY_STATE_ALIAS
            ) || self.page_mapping_source[destination_page]
                != u32::try_from(source_page).map_err(|_| MemoryError::AddressOverflow)?
                || self.page_mapping_destination[source_page]
                    != u32::try_from(destination_page).map_err(|_| MemoryError::AddressOverflow)?
            {
                return Err(MemoryError::MappingConflict {
                    address: destination + (offset * PAGE_SIZE) as u64,
                });
            }

            let source_segment = source_page / PAGES_PER_SEGMENT;
            let source_index = source_page % PAGES_PER_SEGMENT;
            let destination_segment = destination_page / PAGES_PER_SEGMENT;
            let destination_index = destination_page % PAGES_PER_SEGMENT;
            let source_frame = self.segments[source_segment]
                .as_ref()
                .and_then(|segment| segment[source_index]);
            let destination_frame = self.segments[destination_segment]
                .as_ref()
                .and_then(|segment| segment[destination_index]);
            if source_frame.is_none() || source_frame != destination_frame {
                return Err(MemoryError::BackingStoreInvariant);
            }
        }

        for offset in 0..page_count {
            let source_page = source_first + offset;
            let destination_page = destination_first + offset;
            let destination_segment = destination_page / PAGES_PER_SEGMENT;
            let destination_index = destination_page % PAGES_PER_SEGMENT;

            self.segments[destination_segment]
                .as_mut()
                .ok_or(MemoryError::BackingStoreInvariant)?[destination_index] = None;
            self.page_permissions[destination_page] = MemoryPermissions::ALL.bits();
            self.page_attributes[destination_page] = 0;
            self.page_memory_state[destination_page] = MEMORY_STATE_FREE;
            self.page_mapping_source[destination_page] = NO_MAPPING;

            self.page_permissions[source_page] = self.page_saved_permissions[source_page];
            self.page_saved_permissions[source_page] = 0;
            self.page_attributes[source_page] &= !0x01;
            self.page_mapping_destination[source_page] = NO_MAPPING;
        }

        Ok(())
    }

    /// Maps a shared-memory object into this guest address space.
    ///
    /// The mapping keeps the same physical page objects alive across processes.
    /// The requested permissions must be a subset of the object's remote rights.
    pub fn map_shared_memory(
        &mut self,
        address: u64,
        shared: &SharedMemory,
        permissions: MemoryPermissions,
    ) -> Result<(), MemoryError> {
        self.map_shared_memory_with_limit(address, shared, permissions, shared.remote_permissions)
    }

    /// Maps a shared-memory object using the creator's local permission mask.
    pub fn map_shared_memory_as_owner(
        &mut self,
        address: u64,
        shared: &SharedMemory,
        permissions: MemoryPermissions,
    ) -> Result<(), MemoryError> {
        self.map_shared_memory_with_limit(address, shared, permissions, shared.owner_permissions)
    }

    fn map_shared_memory_with_limit(
        &mut self,
        address: u64,
        shared: &SharedMemory,
        permissions: MemoryPermissions,
        permission_limit: MemoryPermissions,
    ) -> Result<(), MemoryError> {
        let length = shared.size;
        if permissions.bits() & !permission_limit.bits() != 0 {
            return Err(MemoryError::InvalidPermission {
                bits: u32::from(permissions.bits()),
            });
        }
        self.validate_page_range(address, length)?;
        let first_page = usize::try_from(address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let page_count = length / PAGE_SIZE;

        for offset in 0..page_count {
            let page = first_page + offset;
            let segment_index = page / PAGES_PER_SEGMENT;
            let page_index = page % PAGES_PER_SEGMENT;
            if self.segments[segment_index]
                .as_ref()
                .and_then(|segment| segment[page_index])
                .is_some()
                || self.page_mapping_source[page] != NO_MAPPING
                || self.page_mapping_destination[page] != NO_MAPPING
                || self.page_shared_memory[page] != 0
                || self.page_transfer_memory[page] != 0
                || self.page_transfer_mapping[page] != 0
                || self.page_memory_state[page] != MEMORY_STATE_FREE
            {
                return Err(MemoryError::MappingConflict {
                    address: address + (offset * PAGE_SIZE) as u64,
                });
            }
        }

        let first_segment = first_page / PAGES_PER_SEGMENT;
        let last_segment = (first_page + page_count - 1) / PAGES_PER_SEGMENT;
        let mut pending_segments = Vec::new();
        pending_segments
            .try_reserve_exact(last_segment - first_segment + 1)
            .map_err(|_| MemoryError::AllocationFailed)?;
        for (index, slot) in self
            .segments
            .iter()
            .enumerate()
            .take(last_segment + 1)
            .skip(first_segment)
        {
            if slot.is_none() {
                let mut segment = Vec::new();
                segment
                    .try_reserve_exact(PAGES_PER_SEGMENT)
                    .map_err(|_| MemoryError::AllocationFailed)?;
                segment.resize_with(PAGES_PER_SEGMENT, || None);
                pending_segments.push((index, segment));
            }
        }
        let new_frame_count = page_count.saturating_sub(self.free_physical_pages.len());
        self.physical_pages
            .try_reserve_exact(new_frame_count)
            .map_err(|_| MemoryError::AllocationFailed)?;
        self.shared_mappings
            .try_reserve(1)
            .map_err(|_| MemoryError::AllocationFailed)?;
        let new_active_count = self
            .active_physical_pages
            .checked_add(page_count)
            .ok_or(MemoryError::AllocationFailed)?;
        shared
            .active_mappings
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                count.checked_add(1)
            })
            .map_err(|_| MemoryError::AllocationFailed)?;

        for (index, segment) in pending_segments {
            self.segments[index] = Some(segment);
        }
        self.shared_mappings.push(SharedMapping {
            shared: shared.clone(),
            address,
        });
        for offset in 0..page_count {
            let page = first_page + offset;
            let segment_index = page / PAGES_PER_SEGMENT;
            let page_index = page % PAGES_PER_SEGMENT;
            let frame = if let Some(reusable) = self.free_physical_pages.pop() {
                self.physical_pages[reusable] = Arc::clone(&shared.pages[offset]);
                reusable
            } else {
                let frame = self.physical_pages.len();
                self.physical_pages.push(Arc::clone(&shared.pages[offset]));
                frame
            };
            self.segments[segment_index]
                .as_mut()
                .ok_or(MemoryError::BackingStoreInvariant)?[page_index] = Some(frame);
            self.page_permissions[page] = permissions.bits();
            self.page_attributes[page] = 0;
            self.page_memory_state[page] = MEMORY_STATE_SHARED;
            self.page_shared_memory[page] = shared.id;
        }
        self.active_physical_pages = new_active_count;
        Ok(())
    }

    /// Unmaps a previously mapped shared-memory object from this address space.
    pub fn unmap_shared_memory(
        &mut self,
        address: u64,
        shared: &SharedMemory,
    ) -> Result<(), MemoryError> {
        let length = shared.size;
        self.validate_page_range(address, length)?;
        let first_page = usize::try_from(address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let page_count = length / PAGE_SIZE;

        let mut frames = Vec::new();
        frames
            .try_reserve_exact(page_count)
            .map_err(|_| MemoryError::AllocationFailed)?;
        for offset in 0..page_count {
            let page = first_page + offset;
            let segment_index = page / PAGES_PER_SEGMENT;
            let page_index = page % PAGES_PER_SEGMENT;
            if self.page_memory_state[page] != MEMORY_STATE_SHARED
                || self.page_shared_memory[page] != shared.id
            {
                return Err(MemoryError::MappingConflict {
                    address: address + (offset * PAGE_SIZE) as u64,
                });
            }
            let frame = self.segments[segment_index]
                .as_ref()
                .and_then(|segment| segment[page_index])
                .ok_or(MemoryError::BackingStoreInvariant)?;
            frames.push(frame);
        }

        let mapping_index = self
            .shared_mappings
            .iter()
            .position(|mapping| mapping.shared.id == shared.id && mapping.address == address)
            .ok_or(MemoryError::BackingStoreInvariant)?;
        self.free_physical_pages
            .try_reserve(page_count)
            .map_err(|_| MemoryError::AllocationFailed)?;
        let new_active_count = self
            .active_physical_pages
            .checked_sub(page_count)
            .ok_or(MemoryError::BackingStoreInvariant)?;
        shared
            .active_mappings
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                count.checked_sub(1)
            })
            .map_err(|_| MemoryError::BackingStoreInvariant)?;
        self.shared_mappings.remove(mapping_index);
        for (offset, frame) in frames.into_iter().enumerate() {
            let page = first_page + offset;
            let segment_index = page / PAGES_PER_SEGMENT;
            let page_index = page % PAGES_PER_SEGMENT;
            self.segments[segment_index]
                .as_mut()
                .ok_or(MemoryError::BackingStoreInvariant)?[page_index] = None;
            self.physical_pages[frame] = empty_backing_page();
            self.free_physical_pages.push(frame);
            self.page_permissions[page] = MemoryPermissions::ALL.bits();
            self.page_attributes[page] = 0;
            self.page_memory_state[page] = MEMORY_STATE_FREE;
            self.page_shared_memory[page] = 0;
        }
        self.active_physical_pages = new_active_count;
        Ok(())
    }

    /// Maps an existing transfer-memory object into this address space.
    /// Horizon requires the exact size and permission mask used at creation.
    /// Mappings share the original physical frames and are released by
    /// unmap_transfer_memory or when this address space is dropped.
    pub fn map_transfer_memory(
        &mut self,
        address: u64,
        transfer: &TransferMemory,
        size: usize,
        permissions: MemoryPermissions,
    ) -> Result<(), MemoryError> {
        if size != transfer.size {
            return Err(MemoryError::InvalidAlignment {
                address,
                length: size,
            });
        }
        if permissions != transfer.permissions {
            return Err(MemoryError::InvalidPermission {
                bits: u32::from(permissions.bits()),
            });
        }
        self.validate_page_range(address, size)?;
        let first_page = usize::try_from(address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let page_count = size / PAGE_SIZE;
        for offset in 0..page_count {
            let page = first_page + offset;
            let segment_index = page / PAGES_PER_SEGMENT;
            let page_index = page % PAGES_PER_SEGMENT;
            if self.segments[segment_index]
                .as_ref()
                .and_then(|segment| segment[page_index])
                .is_some()
                || self.page_mapping_source[page] != NO_MAPPING
                || self.page_mapping_destination[page] != NO_MAPPING
                || self.page_shared_memory[page] != 0
                || self.page_transfer_memory[page] != 0
                || self.page_transfer_mapping[page] != 0
                || self.page_memory_state[page] != MEMORY_STATE_FREE
            {
                return Err(MemoryError::MappingConflict {
                    address: address + (offset * PAGE_SIZE) as u64,
                });
            }
        }

        let first_segment = first_page / PAGES_PER_SEGMENT;
        let last_segment = (first_page + page_count - 1) / PAGES_PER_SEGMENT;
        let mut pending_segments = Vec::new();
        pending_segments
            .try_reserve_exact(last_segment - first_segment + 1)
            .map_err(|_| MemoryError::AllocationFailed)?;
        for (index, slot) in self
            .segments
            .iter()
            .enumerate()
            .take(last_segment + 1)
            .skip(first_segment)
        {
            if slot.is_none() {
                let mut segment = Vec::new();
                segment
                    .try_reserve_exact(PAGES_PER_SEGMENT)
                    .map_err(|_| MemoryError::AllocationFailed)?;
                segment.resize_with(PAGES_PER_SEGMENT, || None);
                pending_segments.push((index, segment));
            }
        }
        let new_frame_count = page_count.saturating_sub(self.free_physical_pages.len());
        self.physical_pages
            .try_reserve_exact(new_frame_count)
            .map_err(|_| MemoryError::AllocationFailed)?;
        self.transfer_mappings
            .try_reserve(1)
            .map_err(|_| MemoryError::AllocationFailed)?;
        let new_active_count = self
            .active_physical_pages
            .checked_add(page_count)
            .ok_or(MemoryError::AllocationFailed)?;
        transfer
            .active_mappings
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                count.checked_add(1)
            })
            .map_err(|_| MemoryError::AllocationFailed)?;

        for (index, segment) in pending_segments {
            self.segments[index] = Some(segment);
        }
        self.transfer_mappings.push(TransferMapping {
            transfer: transfer.clone(),
            address,
        });
        for offset in 0..page_count {
            let page = first_page + offset;
            let segment_index = page / PAGES_PER_SEGMENT;
            let page_index = page % PAGES_PER_SEGMENT;
            let frame = if let Some(reusable) = self.free_physical_pages.pop() {
                self.physical_pages[reusable] = Arc::clone(&transfer.pages[offset]);
                reusable
            } else {
                let frame = self.physical_pages.len();
                self.physical_pages
                    .push(Arc::clone(&transfer.pages[offset]));
                frame
            };
            self.segments[segment_index]
                .as_mut()
                .ok_or(MemoryError::BackingStoreInvariant)?[page_index] = Some(frame);
            self.page_permissions[page] = permissions.bits();
            self.page_attributes[page] = 0;
            self.page_memory_state[page] = if transfer.permissions.bits() == 0 {
                MEMORY_STATE_TRANSFER_ISOLATED
            } else {
                MEMORY_STATE_SHARED_TRANSFERRED
            };
            self.page_transfer_mapping[page] = transfer.id;
        }
        self.active_physical_pages = new_active_count;
        Ok(())
    }

    /// Unmaps a transfer-memory object previously mapped at the exact base address.
    pub fn unmap_transfer_memory(
        &mut self,
        address: u64,
        transfer: &TransferMemory,
        size: usize,
    ) -> Result<(), MemoryError> {
        if size != transfer.size {
            return Err(MemoryError::InvalidAlignment {
                address,
                length: size,
            });
        }
        self.validate_page_range(address, size)?;
        let first_page = usize::try_from(address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let page_count = size / PAGE_SIZE;
        let mapping_index = self
            .transfer_mappings
            .iter()
            .position(|mapping| mapping.transfer.id == transfer.id && mapping.address == address)
            .ok_or(MemoryError::MappingConflict { address })?;

        let mut frames = Vec::new();
        frames
            .try_reserve_exact(page_count)
            .map_err(|_| MemoryError::AllocationFailed)?;
        for offset in 0..page_count {
            let page = first_page + offset;
            let expected_state = if transfer.permissions.bits() == 0 {
                MEMORY_STATE_TRANSFER_ISOLATED
            } else {
                MEMORY_STATE_SHARED_TRANSFERRED
            };
            if self.page_memory_state[page] != expected_state
                || self.page_transfer_mapping[page] != transfer.id
            {
                return Err(MemoryError::MappingConflict {
                    address: address + (offset * PAGE_SIZE) as u64,
                });
            }
            let segment_index = page / PAGES_PER_SEGMENT;
            let page_index = page % PAGES_PER_SEGMENT;
            let frame = self.segments[segment_index]
                .as_ref()
                .and_then(|segment| segment[page_index])
                .ok_or(MemoryError::BackingStoreInvariant)?;
            frames.push(frame);
        }
        self.free_physical_pages
            .try_reserve(page_count)
            .map_err(|_| MemoryError::AllocationFailed)?;
        let new_active_count = self
            .active_physical_pages
            .checked_sub(page_count)
            .ok_or(MemoryError::BackingStoreInvariant)?;
        transfer
            .active_mappings
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                count.checked_sub(1)
            })
            .map_err(|_| MemoryError::BackingStoreInvariant)?;
        self.transfer_mappings.remove(mapping_index);
        for (offset, frame) in frames.into_iter().enumerate() {
            let page = first_page + offset;
            let segment_index = page / PAGES_PER_SEGMENT;
            let page_index = page % PAGES_PER_SEGMENT;
            self.segments[segment_index]
                .as_mut()
                .ok_or(MemoryError::BackingStoreInvariant)?[page_index] = None;
            self.physical_pages[frame] = empty_backing_page();
            self.free_physical_pages.push(frame);
            self.page_permissions[page] = MemoryPermissions::ALL.bits();
            self.page_attributes[page] = 0;
            self.page_memory_state[page] = MEMORY_STATE_FREE;
            self.page_transfer_mapping[page] = 0;
        }
        self.active_physical_pages = new_active_count;
        Ok(())
    }

    /// Creates a transfer-memory object over an existing backed guest range.
    ///
    /// Source pages are reprotected to the requested non-executable permissions
    /// and marked borrowed. The original permissions are restored by
    /// release_transfer_memory when the associated handle is closed.
    pub fn create_transfer_memory(
        &mut self,
        address: u64,
        length: usize,
        permissions: MemoryPermissions,
    ) -> Result<TransferMemory, MemoryError> {
        if !matches!(permissions.bits(), 0 | 1 | 3) {
            return Err(MemoryError::InvalidPermission {
                bits: u32::from(permissions.bits()),
            });
        }
        self.validate_page_range(address, length)?;
        let first_page = usize::try_from(address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let page_count = length / PAGE_SIZE;
        let mut pages = Vec::new();
        pages
            .try_reserve_exact(page_count)
            .map_err(|_| MemoryError::AllocationFailed)?;
        let mut original_permissions = Vec::new();
        original_permissions
            .try_reserve_exact(page_count)
            .map_err(|_| MemoryError::AllocationFailed)?;

        for offset in 0..page_count {
            let page = first_page + offset;
            if self.page_memory_state[page] & MEMORY_STATE_FLAG_CAN_TRANSFER == 0
                || self.page_memory_state[page] & MEMORY_STATE_FLAG_CAN_REPROTECT == 0
            {
                return Err(MemoryError::InvalidMemoryState {
                    address: address + (offset * PAGE_SIZE) as u64,
                    expected: MEMORY_STATE_FLAG_CAN_TRANSFER | MEMORY_STATE_FLAG_CAN_REPROTECT,
                    actual: self.page_memory_state[page],
                });
            }
            if self.page_mapping_source[page] != NO_MAPPING
                || self.page_mapping_destination[page] != NO_MAPPING
                || self.page_shared_memory[page] != 0
                || self.page_transfer_memory[page] != 0
                || self.page_transfer_mapping[page] != 0
                || permissions.bits() & !self.page_permissions[page] != 0
            {
                return Err(MemoryError::MappingConflict {
                    address: address + (offset * PAGE_SIZE) as u64,
                });
            }
            let segment_index = page / PAGES_PER_SEGMENT;
            let page_index = page % PAGES_PER_SEGMENT;
            let frame = self.segments[segment_index]
                .as_ref()
                .and_then(|segment| segment[page_index])
                .ok_or(MemoryError::UnbackedPage {
                    address: address + (offset * PAGE_SIZE) as u64,
                })?;
            let backing = self
                .physical_pages
                .get(frame)
                .ok_or(MemoryError::BackingStoreInvariant)?;
            pages.push(Arc::clone(backing));
            original_permissions.push(self.page_permissions[page]);
        }

        let id = allocate_memory_object_id()?;
        for offset in 0..page_count {
            let page = first_page + offset;
            self.page_permissions[page] = permissions.bits();
            self.page_attributes[page] |= 0x01;
            self.page_transfer_memory[page] = id;
        }

        Ok(TransferMemory {
            id,
            address,
            size: length,
            pages: Arc::new(pages),
            original_permissions,
            permissions,
            active_mappings: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Releases a transfer-memory reservation and restores source-page metadata.
    ///
    /// The reservation is released only when every page still belongs to the
    /// supplied object, preventing stale or mismatched handles from changing memory.
    pub fn release_transfer_memory(
        &mut self,
        transfer: &TransferMemory,
    ) -> Result<(), MemoryError> {
        if transfer.mapping_count() != 0 {
            return Err(MemoryError::MappingConflict {
                address: transfer.address,
            });
        }
        self.validate_page_range(transfer.address, transfer.size)?;
        let first_page = usize::try_from(transfer.address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let page_count = transfer.size / PAGE_SIZE;
        if transfer.original_permissions.len() != page_count {
            return Err(MemoryError::BackingStoreInvariant);
        }

        for offset in 0..page_count {
            let page = first_page + offset;
            if self.page_transfer_memory[page] != transfer.id {
                return Err(MemoryError::MappingConflict {
                    address: transfer.address + (offset * PAGE_SIZE) as u64,
                });
            }
        }

        for (offset, original_permission) in
            transfer.original_permissions.iter().copied().enumerate()
        {
            let page = first_page + offset;
            self.page_permissions[page] = original_permission;
            self.page_attributes[page] &= !0x01;
            self.page_transfer_memory[page] = 0;
        }
        Ok(())
    }

    /// Applies R/W/X permissions while enforcing Horizon's CanReprotect state flag.
    pub fn set_permissions_horizon(
        &mut self,
        address: u64,
        length: usize,
        permissions: MemoryPermissions,
    ) -> Result<(), MemoryError> {
        if !matches!(permissions.bits(), 0 | 1 | 3) {
            return Err(MemoryError::InvalidPermission {
                bits: u32::from(permissions.bits()),
            });
        }
        self.validate_page_range(address, length)?;
        let first_page = usize::try_from(address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let page_count = length / PAGE_SIZE;
        for offset in 0..page_count {
            let page = first_page + offset;
            if self.page_memory_state[page] & MEMORY_STATE_FLAG_CAN_REPROTECT == 0
                || self.page_attributes[page] & 0x18 != 0
            {
                return Err(MemoryError::InvalidMemoryState {
                    address: address + (offset * PAGE_SIZE) as u64,
                    expected: MEMORY_STATE_FLAG_CAN_REPROTECT,
                    actual: self.page_memory_state[page],
                });
            }
        }
        self.set_permissions(address, length, permissions)
    }

    /// Applies R/W/X permissions to a page-aligned range.
    pub fn set_permissions(
        &mut self,
        address: u64,
        length: usize,
        permissions: MemoryPermissions,
    ) -> Result<(), MemoryError> {
        self.validate_page_range(address, length)?;
        let first_page = usize::try_from(address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let page_count = length / PAGE_SIZE;
        for page in first_page..first_page + page_count {
            if self.page_mapping_source[page] != NO_MAPPING
                || self.page_mapping_destination[page] != NO_MAPPING
                || self.page_shared_memory[page] != 0
                || self.page_transfer_memory[page] != 0
                || self.page_transfer_mapping[page] != 0
            {
                return Err(MemoryError::MappingConflict {
                    address: (page as u64) * PAGE_SIZE as u64,
                });
            }
        }
        self.page_permissions[first_page..first_page + page_count].fill(permissions.bits());
        Ok(())
    }

    /// Applies the modeled Horizon Uncached and PermissionLocked attributes.
    pub fn set_attributes(
        &mut self,
        address: u64,
        length: usize,
        mask: u32,
        value: u32,
    ) -> Result<(), MemoryError> {
        const SUPPORTED_ATTRIBUTES: u32 = 0x18;
        if mask & !SUPPORTED_ATTRIBUTES != 0 || value & !SUPPORTED_ATTRIBUTES != 0 {
            return Err(MemoryError::InvalidPermission { bits: mask | value });
        }
        self.validate_page_range(address, length)?;
        let first_page = usize::try_from(address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let page_count = length / PAGE_SIZE;
        for page in first_page..first_page + page_count {
            if self.page_memory_state[page] & MEMORY_STATE_FLAG_CAN_CHANGE_ATTRIBUTE == 0 {
                return Err(MemoryError::InvalidMemoryState {
                    address: (page as u64) * PAGE_SIZE as u64,
                    expected: MEMORY_STATE_FLAG_CAN_CHANGE_ATTRIBUTE,
                    actual: self.page_memory_state[page],
                });
            }
            if self.page_mapping_source[page] != NO_MAPPING
                || self.page_mapping_destination[page] != NO_MAPPING
                || self.page_shared_memory[page] != 0
                || self.page_transfer_memory[page] != 0
                || self.page_transfer_mapping[page] != 0
            {
                return Err(MemoryError::MappingConflict {
                    address: (page as u64) * PAGE_SIZE as u64,
                });
            }
        }
        for attribute in &mut self.page_attributes[first_page..first_page + page_count] {
            *attribute = ((*attribute as u32 & !mask) | (value & mask)) as u8;
        }
        Ok(())
    }

    /// Returns metadata for the maximal contiguous page run containing an address.
    pub fn query_region(&self, address: u64) -> Result<MemoryRegionInfo, MemoryError> {
        self.checked_end(address, 1)?;
        let page = usize::try_from(address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let permissions = self.page_permissions[page];
        let attributes = self.page_attributes[page];
        let is_mapped_alias = self.page_mapping_source[page] != NO_MAPPING;
        let is_protected_source = self.page_mapping_destination[page] != NO_MAPPING;
        let is_shared_memory = self.page_shared_memory[page] != 0;
        let is_transfer_memory =
            self.page_transfer_memory[page] != 0 || self.page_transfer_mapping[page] != 0;
        let memory_state = self.page_memory_state[page];

        let mut first = page;
        while first > 0
            && self.page_permissions[first - 1] == permissions
            && self.page_attributes[first - 1] == attributes
            && (self.page_mapping_source[first - 1] != NO_MAPPING) == is_mapped_alias
            && (self.page_mapping_destination[first - 1] != NO_MAPPING) == is_protected_source
            && (self.page_shared_memory[first - 1] != 0) == is_shared_memory
            && ((self.page_transfer_memory[first - 1] != 0)
                || (self.page_transfer_mapping[first - 1] != 0))
                == is_transfer_memory
            && self.page_memory_state[first - 1] == memory_state
        {
            first -= 1;
        }

        let mut end_page = page + 1;
        while end_page < self.page_permissions.len()
            && self.page_permissions[end_page] == permissions
            && self.page_attributes[end_page] == attributes
            && (self.page_mapping_source[end_page] != NO_MAPPING) == is_mapped_alias
            && (self.page_mapping_destination[end_page] != NO_MAPPING) == is_protected_source
            && (self.page_shared_memory[end_page] != 0) == is_shared_memory
            && ((self.page_transfer_memory[end_page] != 0)
                || (self.page_transfer_mapping[end_page] != 0))
                == is_transfer_memory
            && self.page_memory_state[end_page] == memory_state
        {
            end_page += 1;
        }

        let base_address = (first as u64) * PAGE_SIZE as u64;
        let end_address = ((end_page as u64) * PAGE_SIZE as u64).min(self.guest_size);
        let page_permissions =
            MemoryPermissions::from_bits(permissions).ok_or(MemoryError::BackingStoreInvariant)?;

        Ok(MemoryRegionInfo {
            base_address,
            size: end_address - base_address,
            permissions: page_permissions,
            attributes: u32::from(attributes),
            is_mapped_alias,
            is_protected_source,
            is_shared_memory,
            is_transfer_memory,
            memory_state,
        })
    }

    fn validate_page_range(&self, address: u64, length: usize) -> Result<(), MemoryError> {
        self.checked_end(address, length)?;
        if !address.is_multiple_of(PAGE_SIZE as u64) {
            return Err(MemoryError::UnalignedAddress { address });
        }
        if length == 0 || !length.is_multiple_of(PAGE_SIZE) {
            return Err(MemoryError::InvalidAlignment { address, length });
        }
        Ok(())
    }

    fn check_permissions(
        &self,
        address: u64,
        length: usize,
        required: MemoryPermissions,
    ) -> Result<(), MemoryError> {
        if length == 0 {
            return Ok(());
        }
        let end = self.checked_end(address, length)?;
        let first_page = usize::try_from(address / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        let last_page = usize::try_from((end - 1) / PAGE_SIZE as u64)
            .map_err(|_| MemoryError::AddressOverflow)?;
        for permission_bits in &self.page_permissions[first_page..=last_page] {
            if !MemoryPermissions::from_bits(*permission_bits)
                .is_some_and(|permissions| permissions.contains(required))
            {
                return Err(MemoryError::PermissionDenied {
                    address,
                    length,
                    required: required.bits(),
                });
            }
        }
        Ok(())
    }

    fn checked_end(&self, address: u64, length: usize) -> Result<u64, MemoryError> {
        if address > self.guest_size {
            return Err(MemoryError::OutOfBounds { address, length });
        }
        let length_u64 = u64::try_from(length).map_err(|_| MemoryError::AddressOverflow)?;
        let end = address
            .checked_add(length_u64)
            .ok_or(MemoryError::AddressOverflow)?;
        if end > self.guest_size {
            return Err(MemoryError::OutOfBounds { address, length });
        }
        Ok(end)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        GuestMemory, GuestMemoryLayout, MAX_GUEST_ADDRESS_SPACE, MEMORY_STATE_ALIAS,
        MEMORY_STATE_FREE, MEMORY_STATE_HEAP, MEMORY_STATE_IPC, MEMORY_STATE_SHARED,
        MEMORY_STATE_STACK, MemoryError, MemoryPermissions, MemoryRange, PAGE_SIZE, SharedMemory,
    };
    use std::error::Error;

    #[test]
    fn batch_memory_state_release_validates_every_range_before_mutation()
    -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new((PAGE_SIZE * 8) as u64)?;
        let first = memory.reserve_highest_free_range(PAGE_SIZE, MEMORY_STATE_IPC)?;
        let second = memory.reserve_highest_free_range(PAGE_SIZE, MEMORY_STATE_IPC)?;
        memory.write_u32(first, 0x1122_3344)?;
        memory.write_u32(second, 0x5566_7788)?;
        assert_eq!(memory.resident_pages(), 2);

        assert!(matches!(
            memory.release_memory_states_atomic(&[
                (first, PAGE_SIZE, MEMORY_STATE_IPC),
                (second, PAGE_SIZE, MEMORY_STATE_HEAP),
            ]),
            Err(MemoryError::InvalidMemoryState { .. })
        ));
        assert_eq!(memory.query_region(first)?.memory_state, MEMORY_STATE_IPC);
        assert_eq!(memory.query_region(second)?.memory_state, MEMORY_STATE_IPC);
        assert_eq!(memory.resident_pages(), 2);

        memory.release_memory_states_atomic(&[
            (first, PAGE_SIZE, MEMORY_STATE_IPC),
            (second, PAGE_SIZE, MEMORY_STATE_IPC),
        ])?;
        assert_eq!(memory.resident_pages(), 0);
        assert_eq!(memory.query_region(first)?.memory_state, MEMORY_STATE_FREE);
        assert_eq!(memory.query_region(second)?.memory_state, MEMORY_STATE_FREE);
        Ok(())
    }

    #[test]
    fn highest_free_range_reserves_from_top_and_rejects_exhaustion_atomically()
    -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new((PAGE_SIZE * 8) as u64)?;
        let first = memory.reserve_highest_free_range(PAGE_SIZE * 2, MEMORY_STATE_IPC)?;
        assert_eq!(first, (PAGE_SIZE * 6) as u64);
        let second = memory.reserve_highest_free_range(PAGE_SIZE * 2, MEMORY_STATE_IPC)?;
        assert_eq!(second, (PAGE_SIZE * 4) as u64);
        let third = memory.reserve_highest_free_range(PAGE_SIZE * 4, MEMORY_STATE_IPC)?;
        assert_eq!(third, 0);
        assert!(matches!(
            memory.reserve_highest_free_range(PAGE_SIZE, MEMORY_STATE_IPC),
            Err(MemoryError::NoFreeRange { length: PAGE_SIZE })
        ));
        assert_eq!(memory.query_region(0)?.memory_state, MEMORY_STATE_IPC);
        Ok(())
    }

    #[test]
    fn sparse_reads_are_zero_and_writes_allocate_only_touched_pages() -> Result<(), Box<dyn Error>>
    {
        let mut memory = GuestMemory::try_new(MAX_GUEST_ADDRESS_SPACE)?;
        assert_eq!(memory.resident_pages(), 0);
        assert_eq!(memory.read_u8(0x1000)?, 0);

        memory.write_u8(0x1000, 0xA5)?;
        assert_eq!(memory.read_u8(0x1000)?, 0xA5);
        assert_eq!(memory.resident_pages(), 1);
        Ok(())
    }

    #[test]
    fn reads_and_writes_cross_page_boundaries() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new((PAGE_SIZE * 2) as u64)?;
        let source = [1_u8, 2, 3, 4, 5, 6];
        memory.write((PAGE_SIZE - 3) as u64, &source)?;

        let mut output = [0_u8; 6];
        memory.read((PAGE_SIZE - 3) as u64, &mut output)?;
        assert_eq!(output, source);
        assert_eq!(memory.resident_pages(), 2);
        Ok(())
    }

    #[test]
    fn out_of_bounds_write_does_not_modify_memory() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(16)?;
        let error = memory.write(14, &[0xAA, 0xBB, 0xCC]);
        assert!(matches!(error, Err(MemoryError::OutOfBounds { .. })));
        assert_eq!(memory.read_u8(14)?, 0);
        Ok(())
    }

    #[test]
    fn permission_changes_are_enforced_for_reads_writes_and_instruction_fetches()
    -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new((PAGE_SIZE * 2) as u64)?;
        memory.write_u32(0, 0xD503_201F)?;
        memory.set_permissions(0, PAGE_SIZE, MemoryPermissions::READ)?;

        assert_eq!(memory.read_u32(0)?, 0xD503_201F);
        assert!(matches!(
            memory.write_u32(0, 0),
            Err(MemoryError::PermissionDenied { .. })
        ));
        assert!(matches!(
            memory.fetch_u32(0),
            Err(MemoryError::PermissionDenied { .. })
        ));
        Ok(())
    }

    #[test]
    fn map_memory_aliases_physical_frames_and_unmap_restores_source_permissions()
    -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new((PAGE_SIZE * 4) as u64)?;
        let source = PAGE_SIZE as u64;
        let destination = (PAGE_SIZE * 3) as u64;
        memory.reserve_memory_state(source, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        memory.write_u32(source, 0x1234_5678)?;
        assert_eq!(memory.resident_pages(), 1);

        memory.map_memory(destination, source, PAGE_SIZE)?;
        assert_eq!(memory.resident_pages(), 1);
        assert_eq!(memory.mapped_alias_pages(), 1);
        assert!(matches!(
            memory.read_u32(source),
            Err(MemoryError::PermissionDenied { .. })
        ));
        assert_eq!(memory.read_u32(destination)?, 0x1234_5678);
        let alias_info = memory.query_region(destination)?;
        assert!(alias_info.is_mapped_alias);
        let source_info = memory.query_region(source)?;
        assert!(source_info.is_protected_source);
        assert_eq!(source_info.attributes & 1, 1);

        memory.write_u32(destination, 0xCAFE_BABE)?;
        memory.unmap_memory(destination, source, PAGE_SIZE)?;
        assert_eq!(memory.mapped_alias_pages(), 0);
        assert_eq!(memory.read_u32(source)?, 0xCAFE_BABE);
        assert_eq!(memory.read_u32(destination)?, 0);
        assert_eq!(memory.resident_pages(), 1);
        assert!(!memory.query_region(source)?.is_protected_source);
        Ok(())
    }

    #[test]
    fn partial_unmap_preserves_other_alias_pages() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new((PAGE_SIZE * 6) as u64)?;
        let source = PAGE_SIZE as u64;
        let destination = (PAGE_SIZE * 4) as u64;
        memory.reserve_memory_state(source, PAGE_SIZE * 2, MEMORY_STATE_HEAP)?;
        memory.write_u32(source, 0x1111_1111)?;
        memory.write_u32(source + PAGE_SIZE as u64, 0x2222_2222)?;
        memory.map_memory(destination, source, PAGE_SIZE * 2)?;

        memory.unmap_memory(
            destination + PAGE_SIZE as u64,
            source + PAGE_SIZE as u64,
            PAGE_SIZE,
        )?;
        assert_eq!(memory.mapped_alias_pages(), 1);
        assert!(matches!(
            memory.read_u32(source),
            Err(MemoryError::PermissionDenied { .. })
        ));
        assert_eq!(memory.read_u32(destination)?, 0x1111_1111);
        assert_eq!(memory.read_u32(source + PAGE_SIZE as u64)?, 0x2222_2222);
        assert_eq!(memory.read_u32(destination + PAGE_SIZE as u64)?, 0);
        assert!(
            !memory
                .query_region(source + PAGE_SIZE as u64)?
                .is_protected_source
        );
        Ok(())
    }

    #[test]
    fn failed_map_memory_does_not_protect_any_source_page() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new((PAGE_SIZE * 5) as u64)?;
        let source = PAGE_SIZE as u64;
        let destination = (PAGE_SIZE * 3) as u64;
        memory.reserve_memory_state(source, PAGE_SIZE * 2, MEMORY_STATE_HEAP)?;
        memory.write_u32(source, 0xAABB_CCDD)?;

        let result = memory.map_memory(destination, source, PAGE_SIZE * 2);
        assert!(matches!(result, Err(MemoryError::UnbackedPage { .. })));
        assert_eq!(memory.read_u32(source)?, 0xAABB_CCDD);
        assert_eq!(memory.mapped_alias_pages(), 0);
        assert_eq!(memory.resident_pages(), 1);
        Ok(())
    }

    #[test]
    fn page_attributes_and_query_regions_are_consistent() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new((PAGE_SIZE * 3) as u64)?;
        memory.reserve_memory_state(PAGE_SIZE as u64, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        memory.set_attributes(PAGE_SIZE as u64, PAGE_SIZE, 0x08, 0x08)?;
        let region = memory.query_region(PAGE_SIZE as u64)?;
        assert_eq!(region.base_address, PAGE_SIZE as u64);
        assert_eq!(region.size, PAGE_SIZE as u64);
        assert_eq!(region.attributes, 0x08);
        Ok(())
    }

    #[test]
    fn memory_state_reservation_resize_and_release_are_atomic() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new((PAGE_SIZE * 16) as u64)?;
        let base = (PAGE_SIZE * 4) as u64;

        memory.reserve_memory_state(base, PAGE_SIZE * 2, MEMORY_STATE_HEAP)?;
        let region = memory.query_region(base + 8)?;
        assert_eq!(region.base_address, base);
        assert_eq!(region.size, (PAGE_SIZE * 2) as u64);
        assert_eq!(region.memory_state, MEMORY_STATE_HEAP);

        assert!(matches!(
            memory.reserve_memory_state(base + PAGE_SIZE as u64, PAGE_SIZE, MEMORY_STATE_SHARED),
            Err(MemoryError::InvalidMemoryState {
                expected: MEMORY_STATE_FREE,
                actual: MEMORY_STATE_HEAP,
                ..
            })
        ));

        memory.resize_memory_state(base, PAGE_SIZE * 2, PAGE_SIZE * 3, MEMORY_STATE_HEAP)?;
        assert_eq!(memory.query_region(base)?.size, (PAGE_SIZE * 3) as u64);
        memory.resize_memory_state(base, PAGE_SIZE * 3, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        assert_eq!(memory.query_region(base)?.size, PAGE_SIZE as u64);
        memory.release_memory_state(base, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        assert_eq!(memory.query_region(base)?.memory_state, MEMORY_STATE_FREE);
        Ok(())
    }

    #[test]
    fn configured_stack_bounds_are_enforced_by_map_memory() -> Result<(), Box<dyn Error>> {
        let layout = GuestMemoryLayout {
            process_id: None,
            heap_region: None,
            stack_region: Some(MemoryRange {
                base_address: 0x8000,
                size: 0x4000,
            }),
            alias_region: None,
        };
        let mut memory = GuestMemory::try_new_with_layout(0x20_000, layout)?;
        let source = 0x2000;
        memory.reserve_memory_state(source, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        memory.write_u32(source, 0xDEAD_BEEF)?;

        assert!(matches!(
            memory.map_memory(0x4000, source, PAGE_SIZE),
            Err(MemoryError::InvalidMemoryState {
                expected: MEMORY_STATE_STACK,
                ..
            })
        ));

        memory.map_memory(0x8000, source, PAGE_SIZE)?;
        assert_eq!(
            memory.query_region(0x8000)?.memory_state,
            MEMORY_STATE_STACK
        );
        memory.unmap_memory(0x8000, source, PAGE_SIZE)?;
        assert_eq!(memory.query_region(0x8000)?.memory_state, MEMORY_STATE_FREE);
        Ok(())
    }

    #[test]
    fn legacy_alias_region_uses_the_firmware_alias_memory_state() -> Result<(), Box<dyn Error>> {
        let layout = GuestMemoryLayout {
            process_id: None,
            heap_region: None,
            stack_region: None,
            alias_region: Some(MemoryRange {
                base_address: 0x8000,
                size: 0x4000,
            }),
        };
        let mut memory = GuestMemory::try_new_with_layout(0x20_000, layout)?;
        memory.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        memory.write_u32(0x2000, 0xABCD_EF01)?;
        memory.map_memory(0x8000, 0x2000, PAGE_SIZE)?;
        let mapped = memory.query_region(0x8000)?;
        assert_eq!(mapped.memory_state, MEMORY_STATE_ALIAS);
        assert_eq!(mapped.memory_state & 0xFF, 0x07);
        memory.unmap_memory(0x8000, 0x2000, PAGE_SIZE)?;
        assert_eq!(memory.query_region(0x8000)?.memory_state, MEMORY_STATE_FREE);
        Ok(())
    }

    #[test]
    fn shared_and_transfer_mapping_regions_report_distinct_horizon_states()
    -> Result<(), Box<dyn Error>> {
        let permissions = MemoryPermissions::from_bits(3)
            .ok_or_else(|| std::io::Error::other("invalid test permissions"))?;
        let shared = SharedMemory::try_new(PAGE_SIZE, permissions, permissions)?;
        let mut shared_space = GuestMemory::try_new(0x10_000)?;
        shared_space.map_shared_memory(0x4000, &shared, permissions)?;
        assert_eq!(
            shared_space.query_region(0x4000)?.memory_state,
            MEMORY_STATE_SHARED
        );
        shared_space.unmap_shared_memory(0x4000, &shared)?;
        assert_eq!(
            shared_space.query_region(0x4000)?.memory_state,
            MEMORY_STATE_FREE
        );

        let mut owner = GuestMemory::try_new(0x10_000)?;
        let mut receiver = GuestMemory::try_new(0x10_000)?;
        owner.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        owner.write_u32(0x2000, 0x1234_5678)?;
        let transfer = owner.create_transfer_memory(0x2000, PAGE_SIZE, MemoryPermissions::READ)?;
        receiver.map_transfer_memory(0x6000, &transfer, PAGE_SIZE, MemoryPermissions::READ)?;
        assert_eq!(
            receiver.query_region(0x6000)?.memory_state,
            super::MEMORY_STATE_SHARED_TRANSFERRED
        );
        receiver.unmap_transfer_memory(0x6000, &transfer, PAGE_SIZE)?;
        assert_eq!(
            receiver.query_region(0x6000)?.memory_state,
            MEMORY_STATE_FREE
        );
        owner.release_transfer_memory(&transfer)?;
        Ok(())
    }

    #[test]
    fn releasing_or_shrinking_heap_state_reclaims_backing_pages() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new((PAGE_SIZE * 16) as u64)?;
        let base = (PAGE_SIZE * 4) as u64;
        memory.reserve_memory_state(base, PAGE_SIZE * 2, MEMORY_STATE_HEAP)?;
        memory.write_u32(base, 0x1122_3344)?;
        memory.write_u32(base + PAGE_SIZE as u64, 0xAABB_CCDD)?;
        assert_eq!(memory.resident_pages(), 2);

        memory.resize_memory_state(base, PAGE_SIZE * 2, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        assert_eq!(memory.resident_pages(), 1);
        assert_eq!(memory.read_u32(base + PAGE_SIZE as u64)?, 0);
        assert_eq!(
            memory.query_region(base + PAGE_SIZE as u64)?.memory_state,
            MEMORY_STATE_FREE
        );

        memory.release_memory_state(base, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        assert_eq!(memory.resident_pages(), 0);
        assert_eq!(memory.read_u32(base)?, 0);
        assert_eq!(
            memory.query_region(base)?.permissions,
            MemoryPermissions::ALL
        );
        assert_eq!(memory.query_region(base)?.attributes, 0);
        Ok(())
    }

    #[test]
    fn reservation_rejects_stale_backing_in_a_free_region() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(0x10_000)?;
        let address = 0x2000;
        memory.write_u32(address, 0xDEAD_BEEF)?;
        assert!(matches!(
            memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP),
            Err(MemoryError::MappingConflict { .. })
        ));
        assert_eq!(
            memory.query_region(address)?.memory_state,
            MEMORY_STATE_FREE
        );
        assert_eq!(memory.read_u32(address)?, 0xDEAD_BEEF);
        Ok(())
    }

    #[test]
    fn set_memory_permission_honours_allowed_modes_and_locked_attributes()
    -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(0x10_000)?;
        let address = 0x2000;
        memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        assert!(matches!(
            memory.set_permissions_horizon(address, PAGE_SIZE, MemoryPermissions::WRITE),
            Err(MemoryError::InvalidPermission { .. })
        ));
        assert!(matches!(
            memory.set_permissions_horizon(address, PAGE_SIZE, MemoryPermissions::ALL),
            Err(MemoryError::InvalidPermission { .. })
        ));
        memory.set_attributes(address, PAGE_SIZE, 0x18, 0x18)?;
        assert!(matches!(
            memory.set_permissions_horizon(address, PAGE_SIZE, MemoryPermissions::READ),
            Err(MemoryError::InvalidMemoryState { .. })
        ));
        Ok(())
    }

    #[test]
    fn rejects_guest_memory_above_four_gib() {
        assert!(matches!(
            GuestMemory::try_new(MAX_GUEST_ADDRESS_SPACE + 1),
            Err(MemoryError::InvalidGuestSize { .. })
        ));
    }
    #[test]
    fn shared_memory_is_coherent_across_guest_address_spaces() -> Result<(), Box<dyn Error>> {
        let read_write = MemoryPermissions::from_bits(3)
            .ok_or_else(|| std::io::Error::other("invalid test permissions"))?;
        let shared = SharedMemory::try_new(PAGE_SIZE * 2, read_write, read_write)?;
        let mut first = GuestMemory::try_new(0x20_000)?;
        let mut second = GuestMemory::try_new(0x20_000)?;
        let first_address = 0x4000;
        let second_address = 0x8000;

        first.map_shared_memory(first_address, &shared, read_write)?;
        second.map_shared_memory(second_address, &shared, read_write)?;
        assert_eq!(first.resident_pages(), 2);
        assert_eq!(second.resident_pages(), 2);
        first.write_u32(first_address, 0x1234_5678)?;
        assert_eq!(second.read_u32(second_address)?, 0x1234_5678);
        second.write_u32(second_address + 4, 0xCAFE_BABE)?;
        assert_eq!(first.read_u32(first_address + 4)?, 0xCAFE_BABE);
        assert!(first.query_region(first_address)?.is_shared_memory);

        first.unmap_shared_memory(first_address, &shared)?;
        assert_eq!(first.read_u32(first_address)?, 0);
        assert_eq!(first.resident_pages(), 0);
        assert_eq!(second.read_u32(second_address)?, 0x1234_5678);
        second.unmap_shared_memory(second_address, &shared)?;
        assert_eq!(second.resident_pages(), 0);
        Ok(())
    }

    #[test]
    fn shared_memory_enforces_remote_permissions_and_mapping_identity() -> Result<(), Box<dyn Error>>
    {
        let read_only = MemoryPermissions::READ;
        let shared = SharedMemory::try_new(PAGE_SIZE, MemoryPermissions::ALL, read_only)?;
        let mut memory = GuestMemory::try_new(0x10_000)?;
        let address = 0x4000;

        assert!(matches!(
            memory.map_shared_memory(address, &shared, MemoryPermissions::ALL),
            Err(MemoryError::InvalidPermission { .. })
        ));
        memory.map_shared_memory(address, &shared, read_only)?;
        assert!(matches!(
            memory.write_u8(address, 0xAA),
            Err(MemoryError::PermissionDenied { .. })
        ));
        memory.unmap_shared_memory(address, &shared)?;

        let other = SharedMemory::try_new(PAGE_SIZE, MemoryPermissions::ALL, read_only)?;
        memory.map_shared_memory(address, &shared, read_only)?;
        assert!(matches!(
            memory.unmap_shared_memory(address, &other),
            Err(MemoryError::MappingConflict { .. })
        ));
        memory.unmap_shared_memory(address, &shared)?;
        Ok(())
    }

    #[test]
    fn dropping_address_space_releases_shared_mapping_reference() -> Result<(), Box<dyn Error>> {
        let permissions = MemoryPermissions::from_bits(3)
            .ok_or_else(|| std::io::Error::other("invalid test permissions"))?;
        let shared = SharedMemory::try_new(PAGE_SIZE, permissions, permissions)?;
        {
            let mut memory = GuestMemory::try_new(0x10_000)?;
            memory.map_shared_memory(0x4000, &shared, permissions)?;
            assert_eq!(shared.mapping_count(), 1);
        }
        assert_eq!(shared.mapping_count(), 0);
        Ok(())
    }

    #[test]
    fn transfer_memory_rejects_write_only_and_executable_permissions() -> Result<(), Box<dyn Error>>
    {
        let mut memory = GuestMemory::try_new(0x10_000)?;
        let address = 0x2000;
        memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        memory.write_u32(address, 0x1234_5678)?;
        assert!(matches!(
            memory.create_transfer_memory(address, PAGE_SIZE, MemoryPermissions::WRITE),
            Err(MemoryError::InvalidPermission { .. })
        ));
        assert!(matches!(
            memory.create_transfer_memory(address, PAGE_SIZE, MemoryPermissions::ALL),
            Err(MemoryError::InvalidPermission { .. })
        ));
        Ok(())
    }

    #[test]
    fn transfer_memory_maps_shared_frames_and_blocks_close_until_unmapped()
    -> Result<(), Box<dyn Error>> {
        let read_only = MemoryPermissions::READ;
        let mut owner = GuestMemory::try_new(0x10_000)?;
        let mut receiver = GuestMemory::try_new(0x10_000)?;
        let source = 0x2000;
        let destination = 0x6000;
        owner.reserve_memory_state(source, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        owner.write_u32(source, 0xCAFE_BABE)?;
        let transfer = owner.create_transfer_memory(source, PAGE_SIZE, read_only)?;

        receiver.map_transfer_memory(destination, &transfer, PAGE_SIZE, read_only)?;
        assert_eq!(transfer.mapping_count(), 1);
        assert_eq!(receiver.read_u32(destination)?, 0xCAFE_BABE);
        assert!(receiver.query_region(destination)?.is_transfer_memory);
        assert!(matches!(
            receiver.write_u8(destination, 0x55),
            Err(MemoryError::PermissionDenied { .. })
        ));
        assert!(matches!(
            receiver.map_transfer_memory(0x8000, &transfer, PAGE_SIZE * 2, read_only),
            Err(MemoryError::InvalidAlignment { .. })
        ));
        assert!(matches!(
            receiver.map_transfer_memory(0x8000, &transfer, PAGE_SIZE, MemoryPermissions::ALL),
            Err(MemoryError::InvalidPermission { .. })
        ));
        assert!(matches!(
            owner.release_transfer_memory(&transfer),
            Err(MemoryError::MappingConflict { .. })
        ));

        receiver.unmap_transfer_memory(destination, &transfer, PAGE_SIZE)?;
        assert_eq!(transfer.mapping_count(), 0);
        assert_eq!(receiver.resident_pages(), 0);
        assert!(!receiver.query_region(destination)?.is_transfer_memory);
        owner.release_transfer_memory(&transfer)?;
        assert!(!owner.query_region(source)?.is_transfer_memory);
        Ok(())
    }

    #[test]
    fn dropping_transfer_mapping_address_space_releases_mapping_reference()
    -> Result<(), Box<dyn Error>> {
        let read_only = MemoryPermissions::READ;
        let mut owner = GuestMemory::try_new(0x10_000)?;
        owner.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        owner.write_u32(0x2000, 0x1234_5678)?;
        let transfer = owner.create_transfer_memory(0x2000, PAGE_SIZE, read_only)?;
        {
            let mut receiver = GuestMemory::try_new(0x10_000)?;
            receiver.map_transfer_memory(0x6000, &transfer, PAGE_SIZE, read_only)?;
            assert_eq!(transfer.mapping_count(), 1);
        }
        assert_eq!(transfer.mapping_count(), 0);
        owner.release_transfer_memory(&transfer)?;
        Ok(())
    }

    #[test]
    fn transfer_memory_retains_existing_backing_and_checks_rights() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(0x10_000)?;
        let address = 0x2000;
        memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        memory.write_u32(address, 0xAABB_CCDD)?;
        memory.set_permissions(address, PAGE_SIZE, MemoryPermissions::READ)?;
        let transfer =
            memory.create_transfer_memory(address, PAGE_SIZE, MemoryPermissions::READ)?;
        assert_eq!(transfer.size(), PAGE_SIZE);
        assert_eq!(transfer.backing_pages(), 1);
        assert_eq!(transfer.permissions(), MemoryPermissions::READ);

        let protected = memory.query_region(address)?;
        assert!(protected.is_transfer_memory);
        assert_eq!(protected.permissions, MemoryPermissions::READ);
        assert_eq!(protected.attributes & 1, 1);
        assert!(matches!(
            memory.set_permissions(address, PAGE_SIZE, MemoryPermissions::ALL),
            Err(MemoryError::MappingConflict { .. })
        ));
        assert!(matches!(
            memory.set_attributes(address, PAGE_SIZE, 0x08, 0x08),
            Err(MemoryError::MappingConflict { .. })
        ));
        assert!(matches!(
            memory.write_u8(address, 0x55),
            Err(MemoryError::PermissionDenied { .. })
        ));
        memory.reserve_memory_state(0x4000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        assert!(matches!(
            memory.create_transfer_memory(0x4000, PAGE_SIZE, MemoryPermissions::READ),
            Err(MemoryError::UnbackedPage { .. })
        ));

        memory.release_transfer_memory(&transfer)?;
        let restored = memory.query_region(address)?;
        assert!(!restored.is_transfer_memory);
        assert_eq!(restored.permissions, MemoryPermissions::READ);
        assert_eq!(restored.attributes & 1, 0);
        Ok(())
    }
}
