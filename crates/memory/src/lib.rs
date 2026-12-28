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

        let mut segments = Vec::new();
        segments
            .try_reserve_exact(segment_count)
            .map_err(|_| MemoryError::AllocationFailed)?;
        segments.resize_with(segment_count, || None);

        Ok(Self {
            guest_size,
            segments,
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
        let end = self.checked_end(address, output.len())?;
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

    /// Writes one little-endian 32-bit word.
    pub fn write_u32(&mut self, address: u64, value: u32) -> Result<(), MemoryError> {
        self.write(address, &value.to_le_bytes())
    }

    /// Writes one little-endian 64-bit word.
    pub fn write_u64(&mut self, address: u64, value: u64) -> Result<(), MemoryError> {
        self.write(address, &value.to_le_bytes())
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
    use super::{GuestMemory, MAX_GUEST_ADDRESS_SPACE, MemoryError, PAGE_SIZE};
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
    fn rejects_guest_memory_above_four_gib() {
        assert!(matches!(
            GuestMemory::try_new(MAX_GUEST_ADDRESS_SPACE + 1),
            Err(MemoryError::InvalidGuestSize { .. })
        ));
    }
}
