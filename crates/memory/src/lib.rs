//! Sparse, bounded guest memory for the Switch 1 emulator.
//!
//! The guest address space is capped at 4 GiB. Physical backing is allocated
//! lazily in 4 KiB pages, so creating a 4 GiB guest address space does not
//! reserve 4 GiB of host RAM.

#![forbid(unsafe_code)]

use core::fmt;

/// Maximum supported guest address space (4 GiB).
pub const MAX_GUEST_ADDRESS_SPACE: u64 = 4 * 1024 * 1024 * 1024;
/// Guest page size in bytes.
pub const PAGE_SIZE: usize = 4096;
/// Number of pages described by one second-level page segment.
pub const PAGES_PER_SEGMENT: usize = 1024;

type Page = Vec<u8>;
type Segment = Vec<Option<Page>>;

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
        }
    }
}

impl std::error::Error for MemoryError {}

/// Lazily backed guest address space, limited to 4 GiB.
///
/// The top-level directory and second-level page segments are allocated
/// fallibly. Individual 4 KiB pages are also allocated fallibly and only when
/// first written. Reads from uncommitted pages return zeroes.
pub struct GuestMemory {
    guest_size: u64,
    segments: Vec<Option<Segment>>,
    page_permissions: Vec<u8>,
    page_attributes: Vec<u8>,
}

impl GuestMemory {
    /// Creates a sparse guest address space of the requested size.
    ///
    /// The size must be non-zero and no greater than 4 GiB. It need not be
    /// page-aligned.
    pub fn try_new(guest_size: u64) -> Result<Self, MemoryError> {
        if guest_size == 0 || guest_size > MAX_GUEST_ADDRESS_SPACE {
            return Err(MemoryError::InvalidGuestSize {
                requested: guest_size,
            });
        }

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

        Ok(Self {
            guest_size,
            segments,
            page_permissions,
            page_attributes,
        })
    }

    /// Returns the configured guest address-space size in bytes.
    pub const fn guest_size(&self) -> u64 {
        self.guest_size
    }

    /// Returns the number of physically backed 4 KiB pages.
    pub fn resident_pages(&self) -> usize {
        self.segments
            .iter()
            .filter_map(Option::as_ref)
            .map(|segment| segment.iter().filter(|page| page.is_some()).count())
            .sum()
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
                .and_then(Option::as_ref);

            if let Some(page) = backing {
                output[output_offset..output_offset + count]
                    .copy_from_slice(&page[page_offset..page_offset + count]);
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
                pending_pages.push((segment_index, page_index, page));
            }
        }

        for (segment_index, page_index, page) in pending_pages {
            let Some(segment) = self.segments[segment_index].as_mut() else {
                return Err(MemoryError::BackingStoreInvariant);
            };
            segment[page_index] = Some(page);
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

            let Some(page) = self.segments[segment_index]
                .as_mut()
                .and_then(|segment| segment[page_index].as_mut())
            else {
                return Err(MemoryError::BackingStoreInvariant);
            };

            page[page_offset..page_offset + count]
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

        let mut first = page;
        while first > 0
            && self.page_permissions[first - 1] == permissions
            && self.page_attributes[first - 1] == attributes
        {
            first -= 1;
        }

        let mut end_page = page + 1;
        while end_page < self.page_permissions.len()
            && self.page_permissions[end_page] == permissions
            && self.page_attributes[end_page] == attributes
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
    use super::{GuestMemory, MAX_GUEST_ADDRESS_SPACE, MemoryError, MemoryPermissions, PAGE_SIZE};
    use std::error::Error;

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
    fn page_attributes_and_query_regions_are_consistent() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new((PAGE_SIZE * 3) as u64)?;
        memory.set_attributes(PAGE_SIZE as u64, PAGE_SIZE, 0x08, 0x08)?;
        let region = memory.query_region(PAGE_SIZE as u64)?;
        assert_eq!(region.base_address, PAGE_SIZE as u64);
        assert_eq!(region.size, PAGE_SIZE as u64);
        assert_eq!(region.attributes, 0x08);
        Ok(())
    }

    #[test]
    fn rejects_guest_memory_above_four_gib() {
        assert!(matches!(
            GuestMemory::try_new(MAX_GUEST_ADDRESS_SPACE + 1),
            Err(MemoryError::InvalidGuestSize { .. })
        ));
    }
}
