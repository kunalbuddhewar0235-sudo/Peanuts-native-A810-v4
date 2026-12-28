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

        let pointer_bytes = usize::from(pointer_count)
            .checked_mul(8)
            .ok_or(IpcFormatError::OffsetOverflow)?;
        let map_count = usize::from(send_count)
            .checked_add(usize::from(receive_count))
            .and_then(|n| n.checked_add(usize::from(exchange_count)))
            .ok_or(IpcFormatError::OffsetOverflow)?;
        let descriptor_bytes = pointer_bytes
            .checked_add(
                map_count
                    .checked_mul(12)
                    .ok_or(IpcFormatError::OffsetOverflow)?,
            )
            .ok_or(IpcFormatError::OffsetOverflow)?;
        let descriptor_end = cursor
            .checked_add(descriptor_bytes)
            .ok_or(IpcFormatError::OffsetOverflow)?;
        if descriptor_end > buffer.len() {
            return Err(IpcFormatError::TruncatedDescriptor {
                offset: cursor,
                size: descriptor_bytes,
            });
        }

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

        if receive_list_count != 0 {
            let offset = (((h1 >> 20) & 0x7FF) as usize)
                .checked_mul(4)
                .ok_or(IpcFormatError::OffsetOverflow)?;
            let size = usize::from(receive_list_count)
                .checked_mul(8)
                .ok_or(IpcFormatError::OffsetOverflow)?;
            if offset
                .checked_add(size)
                .ok_or(IpcFormatError::OffsetOverflow)?
                > buffer.len()
            {
                return Err(IpcFormatError::TruncatedDescriptor { offset, size });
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

/// Parsed CMIF SFCI request header and its borrowed parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
}
impl<'a> CmifRequest<'a> {
    /// Parses a CMIF SFCI request from a validated HIPC message.
    pub fn parse(hipc: &HipcMessage<'a>) -> Result<Self, IpcFormatError> {
        let raw = hipc.raw_data;
        if raw.len() < CMIF_HEADER_SIZE {
            return Err(IpcFormatError::TruncatedCmifHeader);
        }
        let (offset, is_domain, object_id, declared) = if raw.starts_with(b"SFCI") {
            (0_usize, false, None, raw.len())
        } else {
            if raw.len() < 32 {
                let actual = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                return Err(IpcFormatError::InvalidCmifSignature { actual });
            }
            let kind = raw[0];
            if kind != 1 {
                return Err(IpcFormatError::InvalidDomainRequestKind { value: kind });
            }
            let size = usize::from(u16::from_le_bytes([raw[2], raw[3]]));
            let id = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
            let available = raw.len() - 16;
            if size < 16 || size > available {
                return Err(IpcFormatError::InvalidDomainRawSize {
                    declared: size,
                    available,
                });
            }
            (16, true, Some(id), size)
        };
        let end = offset
            .checked_add(16)
            .ok_or(IpcFormatError::OffsetOverflow)?;
        let h = raw
            .get(offset..end)
            .ok_or(IpcFormatError::TruncatedCmifHeader)?;
        let signature = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        if signature != CMIF_REQUEST_SIGNATURE {
            return Err(IpcFormatError::InvalidCmifSignature { actual: signature });
        }
        let version = u16::from_le_bytes([h[4], h[5]]);
        if version > 1 {
            return Err(IpcFormatError::UnsupportedCmifVersion { version });
        }
        let reserved = u16::from_le_bytes([h[6], h[7]]);
        if reserved != 0 {
            return Err(IpcFormatError::InvalidCmifReservedField { value: reserved });
        }
        let method_id = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
        let token = u32::from_le_bytes([h[12], h[13], h[14], h[15]]);
        let params_end = if is_domain {
            offset
                .checked_add(declared)
                .ok_or(IpcFormatError::OffsetOverflow)?
        } else {
            raw.len()
        };
        let parameters = raw
            .get(end..params_end)
            .ok_or(IpcFormatError::InvalidDomainRawSize {
                declared,
                available: raw.len().saturating_sub(end),
            })?;
        Ok(Self {
            version,
            method_id,
            token,
            parameters,
            is_domain,
            domain_object_id: object_id,
        })
    }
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
        CMIF_REQUEST_SIGNATURE, CmifRequest, HIPC_MESSAGE_BUFFER_SIZE, HipcMessage, IpcFormatError,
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
        assert_eq!(hipc.raw_data_offset, 32);
        assert!(CmifRequest::parse(&hipc).is_ok());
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
