//! Initial AArch64 interpreter core for Switch 1 guest execution.
//!
//! This is deliberately an interpreter-first implementation. It currently
//! supports a focused instruction subset used to establish fetch, decode,
//! register, branch, arithmetic, and memory-access correctness. It is not a
//! complete ARMv8-A implementation and does not yet execute Switch games.

#![forbid(unsafe_code)]

use core::fmt;
use switch1_memory::{GuestMemory, MemoryError};

const NOP: u32 = 0xD503_201F;

/// Result of executing one AArch64 instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepOutcome {
    /// One ordinary guest instruction completed.
    Executed,
    /// A guest SVC instruction trapped to the Horizon kernel.
    SupervisorCall {
        /// The 16-bit immediate supplied by the guest instruction.
        immediate: u16,
        /// Address of the SVC instruction, before the PC advanced.
        instruction_pc: u64,
    },
}

/// AArch64 condition flags.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Nzcv {
    /// Negative flag.
    pub negative: bool,
    /// Zero flag.
    pub zero: bool,
    /// Carry flag.
    pub carry: bool,
    /// Signed overflow flag.
    pub overflow: bool,
}

/// Errors produced while interpreting an AArch64 instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpuError {
    /// The instruction fetch address is not four-byte aligned.
    MisalignedProgramCounter {
        /// Address of the misaligned instruction fetch.
        pc: u64,
    },
    /// A guest-memory read or write failed.
    Memory(MemoryError),
    /// An arithmetic address calculation overflowed.
    AddressOverflow,
    /// A requested general-purpose register index is outside x0-x30.
    InvalidRegister {
        /// Requested general-purpose register index.
        index: usize,
    },
    /// The interpreter does not implement this instruction encoding.
    UnsupportedInstruction {
        /// Address of the unsupported instruction.
        pc: u64,
        /// Raw 32-bit AArch64 instruction encoding.
        instruction: u32,
    },
}

impl fmt::Display for CpuError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MisalignedProgramCounter { pc } => {
                write!(formatter, "AArch64 PC is not four-byte aligned: {pc:#x}")
            }
            Self::Memory(error) => write!(formatter, "guest-memory error: {error}"),
            Self::AddressOverflow => formatter.write_str("AArch64 effective address overflowed"),
            Self::InvalidRegister { index } => {
                write!(
                    formatter,
                    "invalid AArch64 general-purpose register: {index}"
                )
            }
            Self::UnsupportedInstruction { pc, instruction } => write!(
                formatter,
                "unsupported AArch64 instruction {instruction:#010x} at {pc:#x}"
            ),
        }
    }
}

impl std::error::Error for CpuError {}

impl From<MemoryError> for CpuError {
    fn from(error: MemoryError) -> Self {
        Self::Memory(error)
    }
}

/// Architectural state for one AArch64 guest CPU core.
#[derive(Debug, Clone)]
pub struct Aarch64Cpu {
    registers: [u64; 31],
    stack_pointer: u64,
    program_counter: u64,
    nzcv: Nzcv,
}

impl Aarch64Cpu {
    /// Creates a zeroed CPU state starting at the specified entry address.
    pub const fn new(entry_pc: u64) -> Self {
        Self {
            registers: [0; 31],
            stack_pointer: 0,
            program_counter: entry_pc,
            nzcv: Nzcv {
                negative: false,
                zero: false,
                carry: false,
                overflow: false,
            },
        }
    }

    /// Returns the current program counter.
    pub const fn pc(&self) -> u64 {
        self.program_counter
    }

    /// Sets the current program counter.
    pub fn set_pc(&mut self, pc: u64) {
        self.program_counter = pc;
    }

    /// Returns the stack pointer.
    pub const fn sp(&self) -> u64 {
        self.stack_pointer
    }

    /// Sets the stack pointer.
    pub fn set_sp(&mut self, value: u64) {
        self.stack_pointer = value;
    }

    /// Returns a copy of the condition flags.
    pub const fn nzcv(&self) -> Nzcv {
        self.nzcv
    }

    /// Reads x0-x30. Register 31 is intentionally not exposed because its
    /// meaning depends on the instruction (SP or XZR).
    pub fn register(&self, index: usize) -> Option<u64> {
        self.registers.get(index).copied()
    }

    /// Writes x0-x30.
    pub fn set_register(&mut self, index: usize, value: u64) -> Result<(), CpuError> {
        let Some(register) = self.registers.get_mut(index) else {
            return Err(CpuError::InvalidRegister { index });
        };
        *register = value;
        Ok(())
    }

    /// Fetches and executes one instruction, then advances or updates the PC.
    ///
    /// The PC remains unchanged when fetch, decode, or a memory operation
    /// fails. Unsupported encodings are reported rather than silently treated
    /// as no-ops.
    pub fn step(&mut self, memory: &mut GuestMemory) -> Result<StepOutcome, CpuError> {
        let current_pc = self.program_counter;
        if current_pc & 3 != 0 {
            return Err(CpuError::MisalignedProgramCounter { pc: current_pc });
        }

        let instruction = memory.fetch_u32(current_pc)?;
        let mut next_pc = current_pc.wrapping_add(4);

        if instruction == NOP {
            // Architectural no-op.
        } else if is_pc_relative_address(instruction) {
            self.execute_pc_relative_address(instruction);
        } else if is_wide_immediate(instruction) {
            self.execute_wide_immediate(instruction)?;
        } else if is_add_sub_immediate(instruction) {
            self.execute_add_sub_immediate(instruction);
        } else if is_add_sub_shifted_register(instruction) {
            self.execute_add_sub_shifted_register(instruction)?;
        } else if is_unconditional_branch(instruction) {
            if instruction & (1 << 31) != 0 {
                self.registers[30] = next_pc;
            }
            let immediate = sign_extend(instruction & 0x03FF_FFFF, 26);
            next_pc = current_pc.wrapping_add_signed(i64::from(immediate) * 4);
        } else if is_conditional_branch(instruction) {
            let condition = (instruction & 0xF) as u8;
            if self.condition_holds(condition) {
                let immediate = sign_extend((instruction >> 5) & 0x7_FFFF, 19);
                next_pc = current_pc.wrapping_add_signed(i64::from(immediate) * 4);
            }
        } else if is_compare_branch(instruction) {
            let is_64_bit = instruction & (1 << 31) != 0;
            let nonzero = instruction & (1 << 24) != 0;
            let register_index = (instruction & 0x1F) as usize;
            let value = self.read_gpr(register_index, is_64_bit, false);
            let should_branch = (value != 0) == nonzero;
            if should_branch {
                let immediate = sign_extend((instruction >> 5) & 0x7_FFFF, 19);
                next_pc = current_pc.wrapping_add_signed(i64::from(immediate) * 4);
            }
        } else if is_branch_register(instruction) {
            let register_index = ((instruction >> 5) & 0x1F) as usize;
            let target = self.read_gpr(register_index, true, false);
            match instruction & 0xFFFF_FC1F {
                0xD63F_0000 => self.registers[30] = next_pc, // BLR
                0xD61F_0000 | 0xD65F_0000 => {}
                _ => {
                    return Err(CpuError::UnsupportedInstruction {
                        pc: current_pc,
                        instruction,
                    });
                }
            }
            next_pc = target;
        } else if is_logical_shifted_register(instruction) {
            self.execute_logical_shifted_register(instruction)?;
        } else if is_svc(instruction) {
            let immediate = ((instruction >> 5) & 0xFFFF) as u16;
            self.program_counter = next_pc;
            return Ok(StepOutcome::SupervisorCall {
                immediate,
                instruction_pc: current_pc,
            });
        } else if is_unsigned_load_store(instruction) {
            self.execute_unsigned_load_store(instruction, memory)?;
        } else {
            return Err(CpuError::UnsupportedInstruction {
                pc: current_pc,
                instruction,
            });
        }

        self.program_counter = next_pc;
        Ok(StepOutcome::Executed)
    }

    fn execute_pc_relative_address(&mut self, instruction: u32) {
        let page_relative = instruction & (1 << 31) != 0;
        let immediate_low = (instruction >> 29) & 0x3;
        let immediate_high = (instruction >> 5) & 0x7_FFFF;
        let immediate = sign_extend((immediate_high << 2) | immediate_low, 21);
        let base = if page_relative {
            self.program_counter & !0xFFF
        } else {
            self.program_counter
        };
        let displacement = if page_relative {
            i64::from(immediate) << 12
        } else {
            i64::from(immediate)
        };
        let destination = (instruction & 0x1F) as usize;
        if destination != 31 {
            self.registers[destination] = base.wrapping_add_signed(displacement);
        }
    }

    fn execute_add_sub_shifted_register(
        &mut self,
        instruction: u32,
    ) -> Result<(), CpuError> {
        let is_64_bit = instruction & (1 << 31) != 0;
        let subtract = instruction & (1 << 30) != 0;
        let set_flags = instruction & (1 << 29) != 0;
        let shift_type = (instruction >> 22) & 0x3;
        let shift_amount = (instruction >> 10) & 0x3F;
        if shift_type == 3 || (!is_64_bit && shift_amount >= 32) {
            return Err(CpuError::UnsupportedInstruction {
                pc: self.program_counter,
                instruction,
            });
        }

        let mask = if is_64_bit {
            u64::MAX
        } else {
            u64::from(u32::MAX)
        };
        let source_n = ((instruction >> 5) & 0x1F) as usize;
        let source_m = ((instruction >> 16) & 0x1F) as usize;
        let destination = (instruction & 0x1F) as usize;
        let lhs = self.read_gpr(source_n, is_64_bit, false) & mask;
        let source = self.read_gpr(source_m, is_64_bit, false) & mask;
        let rhs = match shift_type {
            0 => source.wrapping_shl(shift_amount) & mask,
            1 => source.wrapping_shr(shift_amount),
            2 if is_64_bit => ((source as i64) >> shift_amount) as u64,
            2 => (((source as u32 as i32) >> shift_amount) as u32) as u64,
            _ => source,
        } & mask;

        let (raw_result, carry, overflow) = if subtract {
            let (result, borrow) = lhs.overflowing_sub(rhs);
            let overflow = ((lhs ^ rhs) & (lhs ^ result) & sign_bit(is_64_bit)) != 0;
            (result, !borrow, overflow)
        } else {
            let (result, carry) = lhs.overflowing_add(rhs);
            let overflow = (!(lhs ^ rhs) & (lhs ^ result) & sign_bit(is_64_bit)) != 0;
            (result, carry, overflow)
        };
        let result = raw_result & mask;

        if set_flags {
            self.nzcv = Nzcv {
                negative: result & sign_bit(is_64_bit) != 0,
                zero: result == 0,
                carry,
                overflow,
            };
        }
        if destination != 31 {
            self.registers[destination] = result;
        }
        Ok(())
    }

    fn execute_wide_immediate(&mut self, instruction: u32) -> Result<(), CpuError> {
        let is_64_bit = instruction & (1 << 31) != 0;
        let operation = (instruction >> 29) & 0x3;
        let halfword = (instruction >> 21) & 0x3;
        if (!is_64_bit && halfword > 1) || operation == 1 {
            return Err(CpuError::UnsupportedInstruction {
                pc: self.program_counter,
                instruction,
            });
        }

        let shift = halfword * 16;
        let mask = if is_64_bit {
            u64::MAX
        } else {
            u64::from(u32::MAX)
        };
        let immediate = (u64::from((instruction >> 5) & 0xFFFF) << shift) & mask;
        let destination = (instruction & 0x1F) as usize;
        if destination == 31 {
            return Ok(());
        }

        self.registers[destination] = match operation {
            0 => (!immediate) & mask, // MOVN
            2 => immediate,           // MOVZ
            3 => (self.registers[destination] & !(0xFFFF_u64 << shift)) | immediate, // MOVK
            _ => {
                return Err(CpuError::UnsupportedInstruction {
                    pc: self.program_counter,
                    instruction,
                });
            }
        };
        Ok(())
    }

    fn execute_logical_shifted_register(&mut self, instruction: u32) -> Result<(), CpuError> {
        let is_64_bit = instruction & (1 << 31) != 0;
        let operation = (instruction >> 29) & 0x3;
        let invert = instruction & (1 << 21) != 0;
        let shift_type = (instruction >> 22) & 0x3;
        let shift_amount = (instruction >> 10) & 0x3F;
        if !is_64_bit && shift_amount >= 32 {
            return Err(CpuError::UnsupportedInstruction {
                pc: self.program_counter,
                instruction,
            });
        }

        let width_mask = if is_64_bit {
            u64::MAX
        } else {
            u64::from(u32::MAX)
        };
        let rm = ((instruction >> 16) & 0x1F) as usize;
        let rn = ((instruction >> 5) & 0x1F) as usize;
        let rd = (instruction & 0x1F) as usize;
        let lhs = self.read_gpr(rn, is_64_bit, false) & width_mask;
        let mut rhs = self.read_gpr(rm, is_64_bit, false) & width_mask;

        rhs = match shift_type {
            0 => rhs.wrapping_shl(shift_amount) & width_mask,
            1 => rhs.wrapping_shr(shift_amount),
            2 if is_64_bit => ((rhs as i64) >> shift_amount) as u64,
            2 => (((rhs as u32 as i32) >> shift_amount) as u32) as u64,
            3 if is_64_bit => rhs.rotate_right(shift_amount),
            3 => u64::from((rhs as u32).rotate_right(shift_amount)),
            _ => rhs,
        } & width_mask;
        if invert {
            rhs = (!rhs) & width_mask;
        }

        let result = match operation {
            0 => lhs & rhs, // AND / BIC
            1 => lhs | rhs, // ORR / ORN
            2 => lhs ^ rhs, // EOR / EON
            3 => lhs & rhs, // ANDS / BICS
            _ => {
                return Err(CpuError::UnsupportedInstruction {
                    pc: self.program_counter,
                    instruction,
                });
            }
        } & width_mask;

        if rd != 31 {
            self.registers[rd] = result;
        }
        if operation == 3 {
            self.nzcv.negative = result & sign_bit(is_64_bit) != 0;
            self.nzcv.zero = result == 0;
            self.nzcv.carry = false;
            self.nzcv.overflow = false;
        }
        Ok(())
    }

    fn condition_holds(&self, condition: u8) -> bool {
        let n = self.nzcv.negative;
        let z = self.nzcv.zero;
        let c = self.nzcv.carry;
        let v = self.nzcv.overflow;
        match condition & 0xF {
            0x0 => z,            // EQ
            0x1 => !z,           // NE
            0x2 => c,            // CS / HS
            0x3 => !c,           // CC / LO
            0x4 => n,            // MI
            0x5 => !n,           // PL
            0x6 => v,            // VS
            0x7 => !v,           // VC
            0x8 => c && !z,      // HI
            0x9 => !c || z,      // LS
            0xA => n == v,       // GE
            0xB => n != v,       // LT
            0xC => !z && n == v, // GT
            0xD => z || n != v,  // LE
            0xE => true,         // AL
            _ => false,          // NV
        }
    }

    fn execute_add_sub_immediate(&mut self, instruction: u32) {
        let is_64_bit = instruction & (1 << 31) != 0;
        let subtract = instruction & (1 << 30) != 0;
        let set_flags = instruction & (1 << 29) != 0;
        let shift = if instruction & (1 << 22) != 0 { 12 } else { 0 };
        let immediate = u64::from((instruction >> 10) & 0xFFF) << shift;
        let source = ((instruction >> 5) & 0x1F) as usize;
        let destination = (instruction & 0x1F) as usize;
        let mask = if is_64_bit {
            u64::MAX
        } else {
            u64::from(u32::MAX)
        };
        let lhs = self.read_gpr(source, is_64_bit, true) & mask;
        let rhs = immediate & mask;

        let (raw_result, carry_out, overflow) = if subtract {
            let (result, borrow) = lhs.overflowing_sub(rhs);
            let overflow = ((lhs ^ rhs) & (lhs ^ result) & sign_bit(is_64_bit)) != 0;
            (result, !borrow, overflow)
        } else {
            let (result, carry) = lhs.overflowing_add(rhs);
            let overflow = (!(lhs ^ rhs) & (lhs ^ result) & sign_bit(is_64_bit)) != 0;
            (result, carry, overflow)
        };
        let result = raw_result & mask;
        let carry = if !is_64_bit && !subtract {
            raw_result > mask
        } else {
            carry_out
        };

        if set_flags {
            self.nzcv = Nzcv {
                negative: result & sign_bit(is_64_bit) != 0,
                zero: result == 0,
                carry,
                overflow,
            };
        }

        if destination == 31 {
            if !set_flags {
                self.stack_pointer = result;
            }
        } else {
            self.registers[destination] = result;
        }
    }

    fn execute_unsigned_load_store(
        &mut self,
        instruction: u32,
        memory: &mut GuestMemory,
    ) -> Result<(), CpuError> {
        let size_encoding = (instruction >> 30) & 0x3;
        if instruction & (1 << 26) != 0 || instruction & (1 << 23) != 0 {
            return Err(CpuError::UnsupportedInstruction {
                pc: self.program_counter,
                instruction,
            });
        }

        let access_size = 1_u64 << size_encoding;
        let load = instruction & (1 << 22) != 0;
        let immediate = u64::from((instruction >> 10) & 0xFFF);
        let base_register = ((instruction >> 5) & 0x1F) as usize;
        let target_register = (instruction & 0x1F) as usize;
        let base = self.read_gpr(base_register, true, true);
        let offset = immediate * access_size;
        let address = base.checked_add(offset).ok_or(CpuError::AddressOverflow)?;

        if load {
            let value = match access_size {
                1 => u64::from(memory.read_u8(address)?),
                2 => u64::from(memory.read_u16(address)?),
                4 => u64::from(memory.read_u32(address)?),
                8 => memory.read_u64(address)?,
                _ => {
                    return Err(CpuError::UnsupportedInstruction {
                        pc: self.program_counter,
                        instruction,
                    });
                }
            };
            if target_register != 31 {
                self.registers[target_register] = value;
            }
        } else {
            let value = self.read_gpr(target_register, access_size == 8, false);
            match access_size {
                1 => memory.write_u8(address, value as u8)?,
                2 => memory.write_u16(address, value as u16)?,
                4 => memory.write_u32(address, value as u32)?,
                8 => memory.write_u64(address, value)?,
                _ => {
                    return Err(CpuError::UnsupportedInstruction {
                        pc: self.program_counter,
                        instruction,
                    });
                }
            }
        }
        Ok(())
    }

    fn read_gpr(&self, index: usize, is_64_bit: bool, use_sp: bool) -> u64 {
        let value = if index == 31 {
            if use_sp { self.stack_pointer } else { 0 }
        } else {
            self.registers[index]
        };
        if is_64_bit {
            value
        } else {
            value & u64::from(u32::MAX)
        }
    }
}

const fn is_pc_relative_address(instruction: u32) -> bool {
    instruction & 0x1F00_0000 == 0x1000_0000
}

const fn is_wide_immediate(instruction: u32) -> bool {
    instruction & 0x1F80_0000 == 0x1280_0000
}

const fn is_add_sub_immediate(instruction: u32) -> bool {
    instruction & 0x1F00_0000 == 0x1100_0000
}

const fn is_add_sub_shifted_register(instruction: u32) -> bool {
    instruction & 0x1F20_0000 == 0x0B00_0000
}

const fn is_unconditional_branch(instruction: u32) -> bool {
    instruction & 0x7C00_0000 == 0x1400_0000
}

const fn is_compare_branch(instruction: u32) -> bool {
    instruction & 0x7E00_0000 == 0x3400_0000
}

const fn is_conditional_branch(instruction: u32) -> bool {
    instruction & 0xFF00_0010 == 0x5400_0000
}

const fn is_logical_shifted_register(instruction: u32) -> bool {
    instruction & 0x1F00_0000 == 0x0A00_0000
}

const fn is_svc(instruction: u32) -> bool {
    instruction & 0xFFE0_001F == 0xD400_0001
}

const fn is_branch_register(instruction: u32) -> bool {
    let encoding = instruction & 0xFFFF_FC1F;
    encoding == 0xD61F_0000 || encoding == 0xD63F_0000 || encoding == 0xD65F_0000
}

const fn is_unsigned_load_store(instruction: u32) -> bool {
    instruction & 0x3B00_0000 == 0x3900_0000
}

const fn sign_extend(value: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    ((value << shift) as i32) >> shift
}

const fn sign_bit(is_64_bit: bool) -> u64 {
    if is_64_bit { 1_u64 << 63 } else { 1_u64 << 31 }
}

#[cfg(test)]
mod tests {
    use super::{Aarch64Cpu, CpuError, StepOutcome};
    use std::error::Error;
    use switch1_memory::GuestMemory;

    #[test]
    fn executes_movz_add_and_unconditional_branch() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(0, 0xD280_0020)?; // MOVZ X0, #1
        memory.write_u32(4, 0x9100_0801)?; // ADD X1, X0, #2
        memory.write_u32(8, 0x1400_0002)?; // B +8

        let mut cpu = Aarch64Cpu::new(0);
        cpu.step(&mut memory)?;
        cpu.step(&mut memory)?;
        assert_eq!(cpu.register(0), Some(1));
        assert_eq!(cpu.register(1), Some(3));
        cpu.step(&mut memory)?;
        assert_eq!(cpu.pc(), 16);
        Ok(())
    }

    #[test]
    fn executes_store_and_load_unsigned_immediate() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(0, 0xF900_0420)?; // STR X0, [X1, #8]
        memory.write_u32(4, 0xF940_0422)?; // LDR X2, [X1, #8]

        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(0, 0x0123_4567_89AB_CDEF)?;
        cpu.set_register(1, 0x100)?;
        cpu.step(&mut memory)?;
        cpu.step(&mut memory)?;
        assert_eq!(cpu.register(2), Some(0x0123_4567_89AB_CDEF));
        Ok(())
    }

    #[test]
    fn adds_32_bit_value_and_sets_carry_and_zero_flags() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(0, 0x3100_0420)?; // ADDS W0, W1, #1

        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(1, u64::from(u32::MAX))?;
        cpu.step(&mut memory)?;

        assert_eq!(cpu.register(0), Some(0));
        assert!(cpu.nzcv().zero);
        assert!(cpu.nzcv().carry);
        assert!(!cpu.nzcv().negative);
        assert!(!cpu.nzcv().overflow);
        Ok(())
    }

    #[test]
    fn executes_movn_movk_and_logical_shifted_register() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(0, 0x9280_0000)?; // MOVN X0, #0 -> all ones
        memory.write_u32(4, 0xF2A0_2460)?; // MOVK X0, #0x123, LSL #16
        memory.write_u32(8, 0xAA02_0021)?; // ORR X1, X1, X2

        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(1, 0x0F00)?;
        cpu.set_register(2, 0x00F0)?;
        cpu.step(&mut memory)?;
        assert_eq!(cpu.register(0), Some(u64::MAX));
        cpu.step(&mut memory)?;
        assert_eq!(cpu.register(0), Some(0xFFFF_FFFF_0123_FFFF));
        cpu.step(&mut memory)?;
        assert_eq!(cpu.register(1), Some(0x0FF0));
        Ok(())
    }


    #[test]
    fn adr_and_adrp_calculate_pc_relative_addresses() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(0x4000)?;
        memory.write_u32(0, 0x1000_0040)?; // ADR X0, #8
        memory.write_u32(4, 0x9000_0001)?; // ADRP X1, page(PC)

        let mut cpu = Aarch64Cpu::new(0);
        cpu.step(&mut memory)?;
        cpu.step(&mut memory)?;
        assert_eq!(cpu.register(0), Some(8));
        assert_eq!(cpu.register(1), Some(0));
        Ok(())
    }

    #[test]
    fn add_shifted_register_and_byte_halfword_load_store_work(
    ) -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(0, 0x8B02_0020)?; // ADD X0, X1, X2
        memory.write_u32(4, 0x3900_0020)?; // STRB W0, [X1]
        memory.write_u32(8, 0x7940_0022)?; // LDRH W2, [X1]

        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(1, 0x100)?;
        cpu.set_register(2, 5)?;
        cpu.step(&mut memory)?;
        assert_eq!(cpu.register(0), Some(0x105));
        cpu.set_register(0, 0xAB)?;
        cpu.step(&mut memory)?;
        cpu.step(&mut memory)?;
        assert_eq!(cpu.register(2), Some(0xAB));
        Ok(())
    }

    #[test]
    fn conditional_branch_uses_nzcv_flags() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(0, 0x3100_0420)?; // ADDS W0, W1, #1
        memory.write_u32(4, 0x5400_0040)?; // B.EQ +8

        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(1, u64::from(u32::MAX))?;
        cpu.step(&mut memory)?;
        cpu.step(&mut memory)?;
        assert_eq!(cpu.pc(), 12);
        Ok(())
    }

    #[test]
    fn svc_instruction_returns_supervisor_call_trap() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(0, 0xD400_0001 | (0x1234 << 5))?;

        let mut cpu = Aarch64Cpu::new(0);
        let outcome = cpu.step(&mut memory)?;
        assert_eq!(
            outcome,
            StepOutcome::SupervisorCall {
                immediate: 0x1234,
                instruction_pc: 0
            }
        );
        assert_eq!(cpu.pc(), 4);
        Ok(())
    }

    #[test]
    fn unsupported_instruction_does_not_advance_pc() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(0, 0xFFFFFFFF)?;

        let mut cpu = Aarch64Cpu::new(0);
        assert!(matches!(
            cpu.step(&mut memory),
            Err(CpuError::UnsupportedInstruction { .. })
        ));
        assert_eq!(cpu.pc(), 0);
        Ok(())
    }

    #[test]
    fn rejects_misaligned_pc() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(0x1000)?;
        let mut cpu = Aarch64Cpu::new(2);
        assert!(matches!(
            cpu.step(&mut memory),
            Err(CpuError::MisalignedProgramCounter { .. })
        ));
        assert_eq!(cpu.pc(), 2);
        Ok(())
    }
}
