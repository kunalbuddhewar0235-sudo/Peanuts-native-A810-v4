//! Bounded parsers and wire-format helpers for Horizon HIPC and CMIF IPC.
//!
//! The module validates fixed-size thread-local command buffers before exposing
//! borrowed payload slices or handle-descriptor offsets.

use std::fmt;

/// Maximum size of the HIPC command message in a Horizon TLS MessageBuffer.
pub const HIPC_MESSAGE_BUFFER_SIZE: usize = 0x100;
/// Size in bytes of the fixed CMIF request or response header.
pub const CMIF_HEADER_SIZE: usize = 16;
/// Little-endian signature for a CMIF request (`SFCI`).
pub const CMIF_REQUEST_SIGNATURE: u32 = u32::from_le_bytes(*b"SFCI");

/// Malformed or unsupported HIPC/CMIF wire data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcFormatError {
    /// The fixed HIPC header is incomplete.
    TruncatedHeader,
    /// The message type is not a supported CMIF request/reply type.
    InvalidHipcMessageType {
        /// Rejected HIPC message type.
        value: u16,
    },
    /// The supplied message exceeds the fixed TLS MessageBuffer size.
    MessageTooLarge {
        /// Actual supplied message size.
        size: usize,
    },
    /// Checked arithmetic overflowed while calculating a wire-data range.
    OffsetOverflow,
    /// A descriptor range extends beyond the supplied message.
    TruncatedDescriptor {
        /// Starting byte offset of the descriptor range.
        offset: usize,
        /// Required descriptor range size in bytes.
        size: usize,
    },
    /// Reserved HIPC header bits are non-zero.
    ReservedHeaderBits {
        /// The rejected reserved-bit mask.
        value: u32,
    },
    /// The declared raw-data range extends beyond the supplied message.
    TruncatedRawData {
        /// Starting byte offset of raw data.
        offset: usize,
        /// Declared raw-data length in bytes.
        size: usize,
    },
    /// The CMIF header is shorter than its fixed 0x10-byte size.
    TruncatedCmifHeader,
    /// The request signature is not `SFCI`.
    InvalidCmifSignature {
        /// Rejected little-endian signature value.
        actual: u32,
    },
    /// The CMIF request version is not supported by this implementation.
    UnsupportedCmifVersion {
        /// Rejected CMIF version.
        version: u16,
    },
    /// The CMIF reserved header field is non-zero.
    InvalidCmifReservedField {
        /// Rejected reserved field value.
        value: u16,
    },
    /// The CMIF domain request kind is unsupported.
    InvalidDomainRequestKind {
        /// Rejected domain command kind.
        value: u8,
    },
    /// The CMIF domain header declares a raw-data range outside the message.
    InvalidDomainRawSize {
        /// Declared inner message size.
        declared: usize,
        /// Available bytes after the domain header.
        available: usize,
    },
    /// A rewritten or decoded map descriptor address exceeds 39 bits.
    InvalidMapAddress {
        /// Rejected guest virtual address.
        address: u64,
    },
    /// Reserved bits in a pointer, map, or receive-list descriptor are non-zero.
    ReservedDescriptorBits {
        /// Starting byte offset of the rejected descriptor.
        offset: usize,
        /// Rejected reserved-bit mask.
        value: u32,
    },
    /// A buffer descriptor declares an empty range.
    InvalidDescriptorSize {
        /// Starting byte offset of the rejected descriptor.
        offset: usize,
    },
}

impl fmt::Display for IpcFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => write!(f, "HIPC header is truncated"),
            Self::InvalidHipcMessageType { value } => {
                write!(f, "HIPC CMIF request type {value} is not supported")
            }
            Self::MessageTooLarge { size } => write!(
                f,
                "HIPC message size {size:#x} exceeds the TLS message-buffer limit"
            ),
            Self::OffsetOverflow => write!(f, "HIPC message offset overflowed"),
            Self::TruncatedDescriptor { offset, size } => write!(
                f,
                "HIPC descriptor at {offset:#x} with size {size:#x} is truncated"
            ),
            Self::ReservedHeaderBits { value } => {
                write!(f, "HIPC reserved header bits are non-zero: {value:#x}")
            }
            Self::TruncatedRawData { offset, size } => write!(
                f,
                "HIPC raw data at {offset:#x} with size {size:#x} is truncated"
            ),
            Self::TruncatedCmifHeader => write!(f, "CMIF header is truncated"),
            Self::InvalidCmifSignature { actual } => {
                write!(f, "CMIF request signature {actual:#x} is not SFCI")
            }
            Self::UnsupportedCmifVersion { version } => {
                write!(f, "CMIF request version {version} is unsupported")
            }
            Self::InvalidCmifReservedField { value } => {
                write!(f, "CMIF reserved field is non-zero: {value:#x}")
            }
            Self::InvalidDomainRequestKind { value } => {
                write!(f, "CMIF domain request kind {value} is unsupported")
            }
            Self::InvalidDomainRawSize {
                declared,
                available,
            } => write!(
                f,
                "CMIF domain declares {declared:#x} inner bytes, only {available:#x} are available"
            ),
            Self::InvalidMapAddress { address } => {
                write!(f, "HIPC map address {address:#x} exceeds 39 bits")
            }
            Self::ReservedDescriptorBits { offset, value } => write!(
                f,
                "HIPC descriptor at {offset:#x} has non-zero reserved bits {value:#x}"
            ),
            Self::InvalidDescriptorSize { offset } => {
                write!(f, "HIPC buffer descriptor at {offset:#x} has zero size")
            }
        }
    }
}
impl std::error::Error for IpcFormatError {}

fn read_u32(b: &[u8], o: usize) -> Result<u32, IpcFormatError> {
    let e = o.checked_add(4).ok_or(IpcFormatError::OffsetOverflow)?;
    let s = b
        .get(o..e)
        .ok_or(IpcFormatError::TruncatedDescriptor { offset: o, size: 4 })?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn read_u64(b: &[u8], o: usize) -> Result<u64, IpcFormatError> {
    let e = o.checked_add(8).ok_or(IpcFormatError::OffsetOverflow)?;
    let s = b
        .get(o..e)
        .ok_or(IpcFormatError::TruncatedDescriptor { offset: o, size: 8 })?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}
fn align_up(v: usize, a: usize) -> Result<usize, IpcFormatError> {
    v.checked_add(a - 1)
        .map(|n| n & !(a - 1))
        .ok_or(IpcFormatError::OffsetOverflow)
}

/// Direction of one HIPC map descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapDescriptorKind {
    /// Client memory is readable by the server.
    Send,
    /// Server writes results into client memory.
    Receive,
    /// Server can read and write the client buffer.
    Exchange,
}

/// Decoded HIPC send, receive, or exchange map descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapDescriptor {
    /// Direction and server-side access policy.
    pub kind: MapDescriptorKind,
    /// Client virtual address encoded by the descriptor.
    pub address: u64,
    /// Exact byte length encoded by the descriptor.
    pub size: u64,
    /// HIPC map transfer-attribute bits.
    pub transfer_attributes: u8,
    /// Byte offset of the 12-byte MapData record in the message.
    pub wire_offset: usize,
}

/// Decoded HIPC pointer descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerDescriptor {
    /// Index used to associate this pointer with a receive-list buffer.
    pub index: u8,
    /// Guest virtual address encoded by the descriptor.
    pub address: u64,
    /// Exact byte length encoded by the descriptor.
    pub size: u16,
    /// Byte offset of the 8-byte PointerData record in the message.
    pub wire_offset: usize,
}

/// Decoded HIPC receive-list descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiveListDescriptor {
    /// Destination guest virtual address.
    pub address: u64,
    /// Exact byte length.
    pub size: u16,
    /// Byte offset of the 8-byte ReceiveListData record in the message.
    pub wire_offset: usize,
}

/// Validated borrowed view of one HIPC message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HipcMessage<'a> {
    /// HIPC message type tag.
    pub message_type: u16,
    /// Process-local copy-handle values in wire order.
    pub copy_handles: Vec<u32>,
    /// Process-local move-handle values in wire order.
    pub move_handles: Vec<u32>,
    /// Byte offsets of copy-handle values in the original message.
    pub copy_handle_offsets: Vec<usize>,
    /// Byte offsets of move-handle values in the original message.
    pub move_handle_offsets: Vec<usize>,
    /// Optional process identifier included in the special header.
    pub process_id: Option<u64>,
    /// Borrowed raw-data payload, including protocol alignment padding.
    pub raw_data: &'a [u8],
    /// Absolute byte offset of the raw-data payload in the original buffer.
    pub raw_data_offset: usize,
    /// Number of pointer descriptors declared by the HIPC header.
    pub pointer_count: u8,
    /// Number of send descriptors declared by the HIPC header.
    pub send_count: u8,
    /// Number of receive descriptors declared by the HIPC header.
    pub receive_count: u8,
    /// Number of exchange descriptors declared by the HIPC header.
    pub exchange_count: u8,
    /// Number of receive-list descriptors declared by the HIPC header.
    pub receive_list_count: u8,
    /// Decoded pointer descriptors in wire order.
    pub pointer_descriptors: Vec<PointerDescriptor>,
    /// Decoded send, receive, and exchange map descriptors in wire order.
    pub map_descriptors: Vec<MapDescriptor>,
    /// Decoded out-of-line receive-list descriptors.
    pub receive_list_descriptors: Vec<ReceiveListDescriptor>,
}

impl<'a> HipcMessage<'a> {
    /// Parses and validates a complete HIPC TLS MessageBuffer.
    pub fn parse(buffer: &'a [u8]) -> Result<Self, IpcFormatError> {
        if buffer.len() < 8 {
            return Err(IpcFormatError::TruncatedHeader);
        }
        if buffer.len() > HIPC_MESSAGE_BUFFER_SIZE {
            return Err(IpcFormatError::MessageTooLarge { size: buffer.len() });
        }
        let h0 = read_u32(buffer, 0)?;
        let h1 = read_u32(buffer, 4)?;
        let reserved = h1 & 0x000F_C000;
        if reserved != 0 {
            return Err(IpcFormatError::ReservedHeaderBits { value: reserved });
        }
        let pointer_count = ((h0 >> 16) & 0xF) as u8;
        let send_count = ((h0 >> 20) & 0xF) as u8;
        let receive_count = ((h0 >> 24) & 0xF) as u8;
        let exchange_count = ((h0 >> 28) & 0xF) as u8;
        let raw_words = (h1 & 0x3FF) as usize;
        let receive_list_count = ((h1 >> 10) & 0xF) as u8;
        let mut cursor = 8;
        let mut process_id = None;
        let mut copy_handles = Vec::new();
        let mut move_handles = Vec::new();
        let mut copy_handle_offsets = Vec::new();
        let mut move_handle_offsets = Vec::new();

        if h1 & 0x8000_0000 != 0 {
            let special = read_u32(buffer, cursor)?;
            cursor = cursor
                .checked_add(4)
                .ok_or(IpcFormatError::OffsetOverflow)?;
            if special & !0x1FF != 0 {
                return Err(IpcFormatError::ReservedHeaderBits {
                    value: special & !0x1FF,
                });
            }
            if special & 1 != 0 {
                process_id = Some(read_u64(buffer, cursor)?);
                cursor = cursor
                    .checked_add(8)
                    .ok_or(IpcFormatError::OffsetOverflow)?;
            }
            let copy_count = ((special >> 1) & 0xF) as usize;
            let move_count = ((special >> 5) & 0xF) as usize;
            copy_handles
                .try_reserve_exact(copy_count)
                .map_err(|_| IpcFormatError::OffsetOverflow)?;
            copy_handle_offsets
                .try_reserve_exact(copy_count)
                .map_err(|_| IpcFormatError::OffsetOverflow)?;
            for _ in 0..copy_count {
                copy_handle_offsets.push(cursor);
                copy_handles.push(read_u32(buffer, cursor)?);
                cursor = cursor
                    .checked_add(4)
                    .ok_or(IpcFormatError::OffsetOverflow)?;
            }
            move_handles
                .try_reserve_exact(move_count)
                .map_err(|_| IpcFormatError::OffsetOverflow)?;
            move_handle_offsets
                .try_reserve_exact(move_count)
                .map_err(|_| IpcFormatError::OffsetOverflow)?;
            for _ in 0..move_count {
                move_handle_offsets.push(cursor);
                move_handles.push(read_u32(buffer, cursor)?);
                cursor = cursor
                    .checked_add(4)
                    .ok_or(IpcFormatError::OffsetOverflow)?;
            }
        }

        let mut pointer_descriptors = Vec::new();
        pointer_descriptors
            .try_reserve_exact(usize::from(pointer_count))
            .map_err(|_| IpcFormatError::OffsetOverflow)?;
        for _ in 0..pointer_count {
            let wire_offset = cursor;
            let tag = read_u32(buffer, cursor)?;
            let low_address = read_u32(buffer, cursor + 4)?;
            let reserved = tag & ((0x3 << 4) | (0x7 << 9));
            if reserved != 0 {
                return Err(IpcFormatError::ReservedDescriptorBits {
                    offset: wire_offset,
                    value: reserved,
                });
            }
            let size = (tag >> 16) as u16;
            let address = u64::from(low_address)
                | (u64::from((tag >> 12) & 0xF) << 32)
                | (u64::from((tag >> 6) & 0x7) << 36);
            pointer_descriptors.push(PointerDescriptor {
                index: (tag & 0xF) as u8,
                address,
                size,
                wire_offset,
            });
            cursor = cursor
                .checked_add(8)
                .ok_or(IpcFormatError::OffsetOverflow)?;
        }

        let map_count = usize::from(send_count)
            .checked_add(usize::from(receive_count))
            .and_then(|n| n.checked_add(usize::from(exchange_count)))
            .ok_or(IpcFormatError::OffsetOverflow)?;
        let mut map_descriptors = Vec::new();
        map_descriptors
            .try_reserve_exact(map_count)
            .map_err(|_| IpcFormatError::OffsetOverflow)?;
        for (kind, count) in [
            (MapDescriptorKind::Send, send_count),
            (MapDescriptorKind::Receive, receive_count),
            (MapDescriptorKind::Exchange, exchange_count),
        ] {
            for _ in 0..count {
                let wire_offset = cursor;
                let size_low = read_u32(buffer, cursor)?;
                let address_low = read_u32(buffer, cursor + 4)?;
                let tag = read_u32(buffer, cursor + 8)?;
                let reserved = tag & 0x00FF_FFE0;
                if reserved != 0 {
                    return Err(IpcFormatError::ReservedDescriptorBits {
                        offset: wire_offset,
                        value: reserved,
                    });
                }
                let size = u64::from(size_low) | (u64::from((tag >> 24) & 0xF) << 32);
                if size == 0 {
                    return Err(IpcFormatError::InvalidDescriptorSize {
                        offset: wire_offset,
                    });
                }
                let address = u64::from(address_low)
                    | (u64::from((tag >> 28) & 0xF) << 32)
                    | (u64::from((tag >> 2) & 0x7) << 36);
                map_descriptors.push(MapDescriptor {
                    kind,
                    address,
                    size,
                    transfer_attributes: (tag & 0x3) as u8,
                    wire_offset,
                });
                cursor = cursor
                    .checked_add(12)
                    .ok_or(IpcFormatError::OffsetOverflow)?;
            }
        }

        let descriptor_end = cursor;
        let raw_data_offset = align_up(descriptor_end, 16)?;
        let raw_size = raw_words
            .checked_mul(4)
            .ok_or(IpcFormatError::OffsetOverflow)?;
        let raw_end = raw_data_offset
            .checked_add(raw_size)
            .ok_or(IpcFormatError::OffsetOverflow)?;
        let raw_data =
            buffer
                .get(raw_data_offset..raw_end)
                .ok_or(IpcFormatError::TruncatedRawData {
                    offset: raw_data_offset,
                    size: raw_size,
                })?;

        let receive_list_offset = (((h1 >> 20) & 0x7FF) as usize)
            .checked_mul(4)
            .ok_or(IpcFormatError::OffsetOverflow)?;
        if receive_list_count >= 2 && receive_list_offset < raw_end {
            return Err(IpcFormatError::TruncatedDescriptor {
                offset: receive_list_offset,
                size: raw_end.saturating_sub(receive_list_offset),
            });
        }
        let mut receive_list_descriptors = Vec::new();
        let out_of_line_count = match receive_list_count {
            0 | 1 => 0,
            2 => 1,
            count => usize::from(count - 2),
        };
        if out_of_line_count != 0 {
            let offset = receive_list_offset;
            let size = out_of_line_count
                .checked_mul(8)
                .ok_or(IpcFormatError::OffsetOverflow)?;
            let end = offset
                .checked_add(size)
                .ok_or(IpcFormatError::OffsetOverflow)?;
            let descriptors = buffer
                .get(offset..end)
                .ok_or(IpcFormatError::TruncatedDescriptor { offset, size })?;
            receive_list_descriptors
                .try_reserve_exact(out_of_line_count)
                .map_err(|_| IpcFormatError::OffsetOverflow)?;
            for index in 0..out_of_line_count {
                let record = index.checked_mul(8).ok_or(IpcFormatError::OffsetOverflow)?;
                let address_low = read_u32(descriptors, record)?;
                let tag = read_u32(descriptors, record + 4)?;
                if tag & 0x0000_FF80 != 0 {
                    return Err(IpcFormatError::ReservedDescriptorBits {
                        offset: offset + record,
                        value: tag & 0x0000_FF80,
                    });
                }
                let address = u64::from(address_low) | (u64::from(tag & 0x7F) << 32);
                let size = (tag >> 16) as u16;
                if size == 0 {
                    return Err(IpcFormatError::InvalidDescriptorSize {
                        offset: offset + record,
                    });
                }
                receive_list_descriptors.push(ReceiveListDescriptor {
                    address,
                    size,
                    wire_offset: offset + record,
                });
            }
        }
        Ok(Self {
            message_type: (h0 & 0xFFFF) as u16,
            copy_handles,
            move_handles,
            copy_handle_offsets,
            move_handle_offsets,
            process_id,
            raw_data,
            raw_data_offset,
            pointer_count,
            send_count,
            receive_count,
            exchange_count,
            receive_list_count,
            pointer_descriptors,
            map_descriptors,
            receive_list_descriptors,
        })
    }

    /// Returns whether the message has no pointer, map, or receive-list descriptors.
    pub const fn is_raw_data_only(&self) -> bool {
        self.pointer_count == 0
            && self.send_count == 0
            && self.receive_count == 0
            && self.exchange_count == 0
            && self.receive_list_count == 0
    }
}

/// CMIF domain request command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmifDomainRequestKind {
    /// Dispatch a method on the selected domain object.
    InvokeMethod,
    /// Release the selected domain object.
    Release,
}

/// Parsed CMIF SFCI request header and its borrowed parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmifRequest<'a> {
    /// CMIF request version.
    pub version: u16,
    /// Interface method identifier.
    pub method_id: u32,
    /// Caller-supplied context token.
    pub token: u32,
    /// Borrowed method-parameter bytes.
    pub parameters: &'a [u8],
    /// Whether the request uses CMIF domain-object framing.
    pub is_domain: bool,
    /// Target domain object identifier, when domain-framed.
    pub domain_object_id: Option<u32>,
    /// Domain command kind, when domain-framed.
    pub domain_request_kind: Option<CmifDomainRequestKind>,
    /// Additional domain object identifiers supplied after the CMIF raw payload.
    pub domain_input_objects: Vec<u32>,
}
impl<'a> CmifRequest<'a> {
    /// Parses a CMIF SFCI request from a validated HIPC message.
    pub fn parse(hipc: &HipcMessage<'a>) -> Result<Self, IpcFormatError> {
        let raw = hipc.raw_data;
        if raw.len() < CMIF_HEADER_SIZE {
            return Err(IpcFormatError::TruncatedCmifHeader);
        }

        if raw.starts_with(b"SFCI") {
            let header = raw
                .get(..CMIF_HEADER_SIZE)
                .ok_or(IpcFormatError::TruncatedCmifHeader)?;
            let version = u16::from_le_bytes([header[4], header[5]]);
            if version > 1 {
                return Err(IpcFormatError::UnsupportedCmifVersion { version });
            }
            let reserved = u16::from_le_bytes([header[6], header[7]]);
            if reserved != 0 {
                return Err(IpcFormatError::InvalidCmifReservedField { value: reserved });
            }
            let method_id = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
            let token = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
            return Ok(Self {
                version,
                method_id,
                token,
                parameters: &raw[CMIF_HEADER_SIZE..],
                is_domain: false,
                domain_object_id: None,
                domain_request_kind: None,
                domain_input_objects: Vec::new(),
            });
        }

        let request_kind = match raw[0] {
            1 => CmifDomainRequestKind::InvokeMethod,
            2 => CmifDomainRequestKind::Release,
            _ if raw.len() < 32 => {
                let actual = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                return Err(IpcFormatError::InvalidCmifSignature { actual });
            }
            value => return Err(IpcFormatError::InvalidDomainRequestKind { value }),
        };
        let input_object_count = usize::from(raw[1]);
        let inner_raw_size = usize::from(u16::from_le_bytes([raw[2], raw[3]]));
        let object_id = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let reserved = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        if reserved != 0 {
            return Err(IpcFormatError::InvalidCmifReservedField {
                value: (reserved & 0xFFFF) as u16,
            });
        }
        let token = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let inner_start = CMIF_HEADER_SIZE;
        let inner_end = inner_start
            .checked_add(inner_raw_size)
            .ok_or(IpcFormatError::OffsetOverflow)?;
        if inner_end > raw.len() {
            return Err(IpcFormatError::InvalidDomainRawSize {
                declared: inner_raw_size,
                available: raw.len().saturating_sub(inner_start),
            });
        }
        let object_bytes = input_object_count
            .checked_mul(4)
            .ok_or(IpcFormatError::OffsetOverflow)?;
        let object_end = inner_end
            .checked_add(object_bytes)
            .ok_or(IpcFormatError::OffsetOverflow)?;
        if object_end > raw.len() {
            return Err(IpcFormatError::InvalidDomainRawSize {
                declared: object_bytes,
                available: raw.len().saturating_sub(inner_end),
            });
        }

        if request_kind == CmifDomainRequestKind::Release {
            if inner_raw_size != 0 || input_object_count != 0 {
                return Err(IpcFormatError::InvalidDomainRawSize {
                    declared: inner_raw_size,
                    available: 0,
                });
            }
            return Ok(Self {
                version: 0,
                method_id: 0,
                token,
                parameters: &raw[inner_start..inner_start],
                is_domain: true,
                domain_object_id: Some(object_id),
                domain_request_kind: Some(request_kind),
                domain_input_objects: Vec::new(),
            });
        }

        if inner_raw_size < CMIF_HEADER_SIZE {
            return Err(IpcFormatError::InvalidDomainRawSize {
                declared: inner_raw_size,
                available: raw.len().saturating_sub(inner_start),
            });
        }
        let inner =
            raw.get(inner_start..inner_end)
                .ok_or(IpcFormatError::InvalidDomainRawSize {
                    declared: inner_raw_size,
                    available: raw.len().saturating_sub(inner_start),
                })?;
        let signature = u32::from_le_bytes([inner[0], inner[1], inner[2], inner[3]]);
        if signature != CMIF_REQUEST_SIGNATURE {
            return Err(IpcFormatError::InvalidCmifSignature { actual: signature });
        }
        let version = u16::from_le_bytes([inner[4], inner[5]]);
        if version > 1 {
            return Err(IpcFormatError::UnsupportedCmifVersion { version });
        }
        let cmif_reserved = u16::from_le_bytes([inner[6], inner[7]]);
        if cmif_reserved != 0 {
            return Err(IpcFormatError::InvalidCmifReservedField {
                value: cmif_reserved,
            });
        }
        let method_id = u32::from_le_bytes([inner[8], inner[9], inner[10], inner[11]]);
        let inner_token = u32::from_le_bytes([inner[12], inner[13], inner[14], inner[15]]);
        let mut domain_input_objects = Vec::new();
        domain_input_objects
            .try_reserve_exact(input_object_count)
            .map_err(|_| IpcFormatError::OffsetOverflow)?;
        for index in 0..input_object_count {
            let offset = inner_end
                .checked_add(index.checked_mul(4).ok_or(IpcFormatError::OffsetOverflow)?)
                .ok_or(IpcFormatError::OffsetOverflow)?;
            domain_input_objects.push(read_u32(raw, offset)?);
        }
        Ok(Self {
            version,
            method_id,
            token: inner_token,
            parameters: &inner[CMIF_HEADER_SIZE..],
            is_domain: true,
            domain_object_id: Some(object_id),
            domain_request_kind: Some(request_kind),
            domain_input_objects,
        })
    }
}

/// Parsed CMIF domain response framing and its returned domain objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmifDomainResponse<'a> {
    /// Embedded CMIF result code.
    pub result_code: u32,
    /// Embedded CMIF interface identifier.
    pub interface_id: u32,
    /// Method-specific response parameters.
    pub output_parameters: &'a [u8],
    /// Newly returned domain object identifiers.
    pub output_objects: Vec<u32>,
}

impl<'a> CmifDomainResponse<'a> {
    /// Parses a DomainOutHeader, embedded SFCO response, and returned object IDs.
    ///
    /// The 0x10-byte domain header is followed by SFCO and method parameters;
    /// the final count-times-four bytes contain returned object identifiers.
    pub fn parse(raw: &'a [u8]) -> Result<Self, IpcFormatError> {
        if raw.len() < 32 {
            return Err(IpcFormatError::TruncatedCmifHeader);
        }
        let object_count = usize::try_from(read_u32(raw, 0)?)
            .map_err(|_| IpcFormatError::OffsetOverflow)?;
        if raw[4..16].iter().any(|byte| *byte != 0) {
            return Err(IpcFormatError::InvalidCmifReservedField { value: 1 });
        }
        let object_bytes = object_count
            .checked_mul(4)
            .ok_or(IpcFormatError::OffsetOverflow)?;
        let object_start = raw
            .len()
            .checked_sub(object_bytes)
            .ok_or(IpcFormatError::InvalidDomainRawSize {
                declared: object_bytes,
                available: raw.len(),
            })?;
        if object_start < 32 {
            return Err(IpcFormatError::InvalidDomainRawSize {
                declared: object_bytes,
                available: raw.len().saturating_sub(32),
            });
        }
        let cmif = raw
            .get(16..32)
            .ok_or(IpcFormatError::TruncatedCmifHeader)?;
        if &cmif[0..4] != b"SFCO" {
            return Err(IpcFormatError::InvalidCmifSignature {
                actual: u32::from_le_bytes([cmif[0], cmif[1], cmif[2], cmif[3]]),
            });
        }
        let version = u16::from_le_bytes([cmif[4], cmif[5]]);
        if version > 1 {
            return Err(IpcFormatError::UnsupportedCmifVersion { version });
        }
        let reserved = u16::from_le_bytes([cmif[6], cmif[7]]);
        if reserved != 0 {
            return Err(IpcFormatError::InvalidCmifReservedField { value: reserved });
        }
        let result_code = u32::from_le_bytes([cmif[8], cmif[9], cmif[10], cmif[11]]);
        let interface_id = u32::from_le_bytes([cmif[12], cmif[13], cmif[14], cmif[15]]);
        let mut output_objects = Vec::new();
        output_objects
            .try_reserve_exact(object_count)
            .map_err(|_| IpcFormatError::OffsetOverflow)?;
        for index in 0..object_count {
            let offset = object_start
                .checked_add(index.checked_mul(4).ok_or(IpcFormatError::OffsetOverflow)?)
                .ok_or(IpcFormatError::OffsetOverflow)?;
            output_objects.push(read_u32(raw, offset)?);
        }
        Ok(Self {
            result_code,
            interface_id,
            output_parameters: raw
                .get(32..object_start)
                .ok_or(IpcFormatError::InvalidDomainRawSize {
                    declared: object_bytes,
                    available: raw.len().saturating_sub(32),
                })?,
            output_objects,
        })
    }
}

/// Encodes a CMIF DomainOutHeader prefix.
pub fn encode_cmif_domain_reply_header(object_count: u32) -> [u8; 16] {
    let mut output = [0_u8; 16];
    output[0..4].copy_from_slice(&object_count.to_le_bytes());
    output
}

/// Rewrites the 39-bit address in a validated HIPC pointer descriptor.
///
/// The pointer size and receive-list index are preserved.
pub fn rewrite_pointer_descriptor_address(
    message: &mut [u8],
    descriptor: &PointerDescriptor,
    address: u64,
) -> Result<(), IpcFormatError> {
    if address >= (1_u64 << 39) {
        return Err(IpcFormatError::InvalidMapAddress { address });
    }
    let low_offset = descriptor
        .wire_offset
        .checked_add(4)
        .ok_or(IpcFormatError::OffsetOverflow)?;
    let tag_offset = descriptor.wire_offset;
    let low_end = low_offset
        .checked_add(4)
        .ok_or(IpcFormatError::OffsetOverflow)?;
    let tag_end = tag_offset
        .checked_add(4)
        .ok_or(IpcFormatError::OffsetOverflow)?;
    let low = message
        .get_mut(low_offset..low_end)
        .ok_or(IpcFormatError::TruncatedDescriptor {
            offset: low_offset,
            size: 4,
        })?;
    low.copy_from_slice(&(address as u32).to_le_bytes());
    let tag = message
        .get_mut(tag_offset..tag_end)
        .ok_or(IpcFormatError::TruncatedDescriptor {
            offset: tag_offset,
            size: 4,
        })?;
    let old = u32::from_le_bytes([tag[0], tag[1], tag[2], tag[3]]);
    let address_bits = (0x7 << 6) | (0xF << 12);
    let updated = (old & !address_bits)
        | ((((address >> 36) as u32) & 0x7) << 6)
        | ((((address >> 32) as u32) & 0xF) << 12);
    tag.copy_from_slice(&updated.to_le_bytes());
    Ok(())
}

/// Rewrites the 39-bit virtual address in a validated map descriptor.
///
/// The size and transfer-attribute bits are preserved.
pub fn rewrite_map_descriptor_address(
    message: &mut [u8],
    descriptor: &MapDescriptor,
    address: u64,
) -> Result<(), IpcFormatError> {
    if address >= (1_u64 << 39) {
        return Err(IpcFormatError::InvalidMapAddress { address });
    }
    let low_offset = descriptor
        .wire_offset
        .checked_add(4)
        .ok_or(IpcFormatError::OffsetOverflow)?;
    let tag_offset = descriptor
        .wire_offset
        .checked_add(8)
        .ok_or(IpcFormatError::OffsetOverflow)?;
    let low_end = low_offset
        .checked_add(4)
        .ok_or(IpcFormatError::OffsetOverflow)?;
    let tag_end = tag_offset
        .checked_add(4)
        .ok_or(IpcFormatError::OffsetOverflow)?;
    let low = message
        .get_mut(low_offset..low_end)
        .ok_or(IpcFormatError::TruncatedDescriptor {
            offset: low_offset,
            size: 4,
        })?;
    low.copy_from_slice(&(address as u32).to_le_bytes());
    let tag = message
        .get_mut(tag_offset..tag_end)
        .ok_or(IpcFormatError::TruncatedDescriptor {
            offset: tag_offset,
            size: 4,
        })?;
    let old = u32::from_le_bytes([tag[0], tag[1], tag[2], tag[3]]);
    let address_bits = (0x7 << 2) | (0xF << 28);
    let updated = (old & !address_bits)
        | ((((address >> 36) as u32) & 0x7) << 2)
        | ((((address >> 32) as u32) & 0xF) << 28);
    tag.copy_from_slice(&updated.to_le_bytes());
    Ok(())
}

/// Encodes the fixed CMIF SFCO reply header.
///
/// The returned bytes contain the response version, result code, and interface
/// identifier; command-specific output parameters are appended by the caller.
pub fn encode_cmif_reply_header(version: u16, result: u32, interface_id: u32) -> [u8; 16] {
    let mut output = [0_u8; 16];
    output[0..4].copy_from_slice(b"SFCO");
    output[4..6].copy_from_slice(&version.min(1).to_le_bytes());
    output[8..12].copy_from_slice(&result.to_le_bytes());
    output[12..16].copy_from_slice(&interface_id.to_le_bytes());
    output
}

#[cfg(test)]
mod tests {
    use super::{
        CMIF_REQUEST_SIGNATURE, CmifDomainRequestKind, CmifDomainResponse, CmifRequest,
        HIPC_MESSAGE_BUFFER_SIZE, HipcMessage, IpcFormatError, MapDescriptorKind,
        encode_cmif_domain_reply_header, rewrite_map_descriptor_address,
        rewrite_pointer_descriptor_address,
    };

    fn request(with_handles: bool) -> Vec<u8> {
        let offset = if with_handles { 32 } else { 16 };
        let mut data = vec![0_u8; offset + 24];
        if with_handles {
            data[0..4].copy_from_slice(&(0x4_u32 | (1 << 16)).to_le_bytes());
            data[4..8].copy_from_slice(&(0x8000_0000_u32 | 6).to_le_bytes());
            data[8..12].copy_from_slice(&((1_u32 << 1) | (1_u32 << 5)).to_le_bytes());
            data[12..16].copy_from_slice(&0x1234_u32.to_le_bytes());
            data[16..20].copy_from_slice(&0x5678_u32.to_le_bytes());
            data[20..24].copy_from_slice(&(4_u32 << 16).to_le_bytes());
            data[24..28].copy_from_slice(&0x2000_u32.to_le_bytes());
        } else {
            data[0..4].copy_from_slice(&0x4_u32.to_le_bytes());
            data[4..8].copy_from_slice(&6_u32.to_le_bytes());
        }
        data[offset..offset + 4].copy_from_slice(&CMIF_REQUEST_SIGNATURE.to_le_bytes());
        data[offset + 4..offset + 6].copy_from_slice(&1_u16.to_le_bytes());
        data[offset + 8..offset + 12].copy_from_slice(&7_u32.to_le_bytes());
        data[offset + 12..offset + 16].copy_from_slice(&0xAABB_CCDD_u32.to_le_bytes());
        data[offset + 16..offset + 24].copy_from_slice(&0x1122_3344_5566_7788_u64.to_le_bytes());
        data
    }

    #[test]
    fn parses_cmif_header_and_parameters() {
        let data = request(false);
        let hipc = HipcMessage::parse(&data).expect("HIPC parse");
        let cmif = CmifRequest::parse(&hipc).expect("CMIF parse");
        assert_eq!(cmif.method_id, 7);
        assert_eq!(cmif.token, 0xAABB_CCDD);
        assert_eq!(cmif.version, 1);
        assert_eq!(cmif.parameters, &0x1122_3344_5566_7788_u64.to_le_bytes());
        assert!(hipc.is_raw_data_only());
    }

    #[test]
    fn parses_copy_and_move_handle_descriptors() {
        let data = request(true);
        let hipc = HipcMessage::parse(&data).expect("HIPC parse");
        assert_eq!(hipc.copy_handles, vec![0x1234]);
        assert_eq!(hipc.move_handles, vec![0x5678]);
        assert_eq!(hipc.copy_handle_offsets, vec![12]);
        assert_eq!(hipc.move_handle_offsets, vec![16]);
        assert_eq!(hipc.pointer_descriptors.len(), 1);
        assert_eq!(hipc.pointer_descriptors[0].address, 0x2000);
        assert_eq!(hipc.pointer_descriptors[0].size, 4);
        assert_eq!(hipc.raw_data_offset, 32);
        assert!(CmifRequest::parse(&hipc).is_ok());
    }

    #[test]
    fn decodes_send_receive_exchange_map_descriptors_and_round_trips_address() {
        let mut data = vec![0_u8; 64];
        let header0 = 1_u32 | (1 << 20) | (1 << 24) | (1 << 28);
        data[0..4].copy_from_slice(&header0.to_le_bytes());
        data[4..8].copy_from_slice(&4_u32.to_le_bytes());
        let source_address = 0x12_3456_7000_u64;
        let size = 0x1_0000_0020_u64;
        let encode = |kind_attr: u32, offset: usize, data: &mut [u8]| {
            let low_size = size as u32;
            let low_address = source_address as u32;
            let tag = kind_attr
                | ((((size >> 32) as u32) & 0xF) << 24)
                | ((((source_address >> 32) as u32) & 0xF) << 28)
                | ((((source_address >> 36) as u32) & 0x7) << 2);
            data[offset..offset + 4].copy_from_slice(&low_size.to_le_bytes());
            data[offset + 4..offset + 8].copy_from_slice(&low_address.to_le_bytes());
            data[offset + 8..offset + 12].copy_from_slice(&tag.to_le_bytes());
        };
        encode(1, 8, &mut data);
        encode(2, 20, &mut data);
        encode(3, 32, &mut data);
        data[48..52].copy_from_slice(&CMIF_REQUEST_SIGNATURE.to_le_bytes());

        let receive_descriptor = {
            let parsed = HipcMessage::parse(&data).expect("parse HIPC map descriptors");
            assert_eq!(parsed.map_descriptors.len(), 3);
            assert_eq!(parsed.map_descriptors[0].kind, MapDescriptorKind::Send);
            assert_eq!(parsed.map_descriptors[1].kind, MapDescriptorKind::Receive);
            assert_eq!(parsed.map_descriptors[2].kind, MapDescriptorKind::Exchange);
            assert_eq!(parsed.map_descriptors[0].address, source_address);
            assert_eq!(parsed.map_descriptors[1].size, size);
            assert_eq!(parsed.map_descriptors[2].transfer_attributes, 3);
            parsed.map_descriptors[1]
        };

        let rewritten = 0x0A_1234_5000_u64;
        rewrite_map_descriptor_address(&mut data, &receive_descriptor, rewritten)
            .expect("rewrite descriptor address");
        let reparsed = HipcMessage::parse(&data).expect("parse rewritten descriptor");
        assert_eq!(reparsed.map_descriptors[1].address, rewritten);
        assert_eq!(reparsed.map_descriptors[1].size, size);
        assert_eq!(reparsed.map_descriptors[1].transfer_attributes, 2);
    }

    #[test]
    fn parses_domain_out_objects_and_cmif_response() {
        let mut raw = vec![0_u8; 40];
        raw[0..4].copy_from_slice(&2_u32.to_le_bytes());
        raw[16..20].copy_from_slice(b"SFCO");
        raw[20..22].copy_from_slice(&1_u16.to_le_bytes());
        raw[24..28].copy_from_slice(&0x1234_u32.to_le_bytes());
        raw[28..32].copy_from_slice(&0x5678_u32.to_le_bytes());
        raw[32..36].copy_from_slice(&7_u32.to_le_bytes());
        raw[36..40].copy_from_slice(&9_u32.to_le_bytes());
        let response = CmifDomainResponse::parse(&raw).expect("parse domain response");
        assert_eq!(response.result_code, 0x1234);
        assert_eq!(response.interface_id, 0x5678);
        assert!(response.output_parameters.is_empty());
        assert_eq!(response.output_objects, vec![7, 9]);
        assert_eq!(encode_cmif_domain_reply_header(2), raw[0..16]);
    }

    #[test]
    fn rejects_domain_response_reserved_and_truncated_object_fields() {
        let mut raw = vec![0_u8; 36];
        raw[16..20].copy_from_slice(b"SFCO");
        raw[20..22].copy_from_slice(&1_u16.to_le_bytes());
        raw[0..4].copy_from_slice(&1_u32.to_le_bytes());
        raw[4] = 1;
        assert!(matches!(
            CmifDomainResponse::parse(&raw),
            Err(IpcFormatError::InvalidCmifReservedField { .. })
        ));
        raw[4] = 0;
        raw[0..4].copy_from_slice(&2_u32.to_le_bytes());
        assert!(matches!(
            CmifDomainResponse::parse(&raw),
            Err(IpcFormatError::InvalidDomainRawSize { .. })
        ));
    }

    #[test]
    fn rewrites_pointer_descriptor_address_preserving_size_and_index() {
        let mut bytes = vec![0_u8; 32];
        bytes[0..4].copy_from_slice(&((8_u32 << 16) | 5).to_le_bytes());
        bytes[4..8].copy_from_slice(&0x2345_6789_u32.to_le_bytes());
        let descriptor = super::PointerDescriptor {
            index: 5,
            address: 0x12_2345_6789,
            size: 8,
            wire_offset: 0,
        };
        let target = 0x07_1234_5000_u64;
        rewrite_pointer_descriptor_address(&mut bytes, &descriptor, target)
            .expect("rewrite pointer descriptor");
        let mut message = vec![0_u8; 32];
        message[0..4].copy_from_slice(&(1_u32 << 16).to_le_bytes());
        message[4..8].copy_from_slice(&4_u32.to_le_bytes());
        message[8..16].copy_from_slice(&bytes[0..8]);
        message[16..20].copy_from_slice(&CMIF_REQUEST_SIGNATURE.to_le_bytes());
        let parsed = HipcMessage::parse(&message).expect("parse rewritten pointer descriptor");
        assert_eq!(parsed.pointer_descriptors[0].address, target);
        assert_eq!(parsed.pointer_descriptors[0].size, 8);
        assert_eq!(parsed.pointer_descriptors[0].index, 5);
    }

    #[test]
    fn parses_domain_invoke_and_release_commands() {
        let mut invoke = vec![0_u8; 64];
        invoke[0..4].copy_from_slice(&1_u32.to_le_bytes());
        invoke[4..8].copy_from_slice(&12_u32.to_le_bytes());
        invoke[16] = 1;
        invoke[17] = 1;
        invoke[18..20].copy_from_slice(&16_u16.to_le_bytes());
        invoke[20..24].copy_from_slice(&7_u32.to_le_bytes());
        invoke[32..36].copy_from_slice(&CMIF_REQUEST_SIGNATURE.to_le_bytes());
        invoke[36..38].copy_from_slice(&1_u16.to_le_bytes());
        invoke[40..44].copy_from_slice(&0x44_u32.to_le_bytes());
        invoke[44..48].copy_from_slice(&0xAABB_CCDD_u32.to_le_bytes());
        invoke[48..52].copy_from_slice(&0x99_u32.to_le_bytes());
        let parsed_hipc = HipcMessage::parse(&invoke).expect("parse domain HIPC");
        let parsed = CmifRequest::parse(&parsed_hipc).expect("parse domain invoke");
        assert!(parsed.is_domain);
        assert_eq!(
            parsed.domain_request_kind,
            Some(CmifDomainRequestKind::InvokeMethod)
        );
        assert_eq!(parsed.domain_object_id, Some(7));
        assert_eq!(parsed.method_id, 0x44);
        assert_eq!(parsed.domain_input_objects, vec![0x99]);

        let mut release = vec![0_u8; 32];
        release[0..4].copy_from_slice(&1_u32.to_le_bytes());
        release[4..8].copy_from_slice(&4_u32.to_le_bytes());
        release[16] = 2;
        release[20..24].copy_from_slice(&7_u32.to_le_bytes());
        let parsed_hipc = HipcMessage::parse(&release).expect("parse domain release HIPC");
        let parsed = CmifRequest::parse(&parsed_hipc).expect("parse domain release");
        assert_eq!(
            parsed.domain_request_kind,
            Some(CmifDomainRequestKind::Release)
        );
        assert_eq!(parsed.domain_object_id, Some(7));
        assert_eq!(parsed.method_id, 0);
    }

    #[test]
    fn rejects_map_descriptor_reserved_bits_and_empty_size() {
        let mut data = vec![0_u8; 32];
        data[0..4].copy_from_slice(&(1_u32 | (1 << 20)).to_le_bytes());
        data[4..8].copy_from_slice(&4_u32.to_le_bytes());
        data[8..12].copy_from_slice(&1_u32.to_le_bytes());
        data[12..16].copy_from_slice(&0x2000_u32.to_le_bytes());
        data[16..20].copy_from_slice(&(1_u32 << 5).to_le_bytes());
        assert!(matches!(
            HipcMessage::parse(&data),
            Err(IpcFormatError::ReservedDescriptorBits { .. })
        ));
        data[16..20].fill(0);
        data[8..12].fill(0);
        assert!(matches!(
            HipcMessage::parse(&data),
            Err(IpcFormatError::InvalidDescriptorSize { .. })
        ));
    }

    #[test]
    fn rejects_truncated_and_oversized_buffers() {
        assert_eq!(
            HipcMessage::parse(&[0; 7]),
            Err(IpcFormatError::TruncatedHeader)
        );
        assert!(matches!(
            HipcMessage::parse(&vec![0; HIPC_MESSAGE_BUFFER_SIZE + 1]),
            Err(IpcFormatError::MessageTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_truncated_raw_data() {
        let mut data = vec![0_u8; 16];
        data[4..8].copy_from_slice(&8_u32.to_le_bytes());
        assert!(matches!(
            HipcMessage::parse(&data),
            Err(IpcFormatError::TruncatedRawData { .. })
        ));
    }

    #[test]
    fn rejects_bad_cmif_signature_and_version() {
        let mut data = request(false);
        data[16..20].copy_from_slice(&0_u32.to_le_bytes());
        let hipc = HipcMessage::parse(&data).expect("HIPC parse");
        assert!(matches!(
            CmifRequest::parse(&hipc),
            Err(IpcFormatError::InvalidCmifSignature { .. })
        ));
        let mut data = request(false);
        data[20..22].copy_from_slice(&2_u16.to_le_bytes());
        let hipc = HipcMessage::parse(&data).expect("HIPC parse");
        assert!(matches!(
            CmifRequest::parse(&hipc),
            Err(IpcFormatError::UnsupportedCmifVersion { version: 2 })
        ));
    }
}
