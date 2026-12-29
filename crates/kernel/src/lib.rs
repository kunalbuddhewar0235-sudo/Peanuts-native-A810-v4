//! Early Horizon kernel model: SVC dispatch, thread scheduling and sync objects.
//!
//! This is an executable foundation, not a complete Horizon OS ABI. SVC
//! numbers and register conventions follow the documented Switch syscall table.
//! Exact Horizon result-code translation remains a separate compatibility layer.

#![forbid(unsafe_code)]

pub mod ipc;

use core::fmt;
use std::collections::{BTreeMap, VecDeque};
use switch1_cpu::{Aarch64Cpu, CpuError, StepOutcome};
use switch1_memory::{
    GuestMemory, MAX_GUEST_ADDRESS_SPACE, MEMORY_STATE_FLAG_IPC_SEND_ALLOWED,
    MEMORY_STATE_FLAG_IPC_SEND_ALLOWED_TYPE1, MEMORY_STATE_FLAG_IPC_SEND_ALLOWED_TYPE3,
    MEMORY_STATE_HEAP, MEMORY_STATE_IPC, MEMORY_STATE_NON_DEVICE_IPC, MEMORY_STATE_NON_SECURE_IPC,
    MemoryError, MemoryPermissions, PAGE_SIZE, SharedMemory, TransferMemory,
};

/// Horizon SVC number: create a thread.
pub const SVC_CREATE_THREAD: u16 = 0x08;
/// Horizon SVC number: start a thread.
pub const SVC_START_THREAD: u16 = 0x09;
/// Horizon SVC number: exit the current thread.
pub const SVC_EXIT_THREAD: u16 = 0x0A;
/// Horizon SVC number: sleep or yield the current thread.
pub const SVC_SLEEP_THREAD: u16 = 0x0B;
/// Horizon SVC number: get a thread priority.
pub const SVC_GET_THREAD_PRIORITY: u16 = 0x0C;
/// Horizon SVC number: set a thread priority.
pub const SVC_SET_THREAD_PRIORITY: u16 = 0x0D;
/// Horizon SVC number: resize the process heap.
pub const SVC_SET_HEAP_SIZE: u16 = 0x01;
/// Horizon SVC number: change memory permissions.
pub const SVC_SET_MEMORY_PERMISSION: u16 = 0x02;
/// Horizon SVC number: change memory attributes.
pub const SVC_SET_MEMORY_ATTRIBUTE: u16 = 0x03;
/// Horizon SVC number: map pages from one guest address to another.
pub const SVC_MAP_MEMORY: u16 = 0x04;
/// Horizon SVC number: unmap a previously aliased guest range.
pub const SVC_UNMAP_MEMORY: u16 = 0x05;
/// Horizon SVC number: map a shared-memory object.
pub const SVC_MAP_SHARED_MEMORY: u16 = 0x13;
/// Horizon SVC number: unmap a shared-memory object.
pub const SVC_UNMAP_SHARED_MEMORY: u16 = 0x14;
/// Horizon SVC number: create a transfer-memory object.
pub const SVC_CREATE_TRANSFER_MEMORY: u16 = 0x15;

/// Horizon SVC: read a ResourceLimit object's configured value (0x30).
pub const SVC_GET_RESOURCE_LIMIT_LIMIT_VALUE: u16 = 0x30;
/// Horizon SVC: read a ResourceLimit object's current value (0x31).
pub const SVC_GET_RESOURCE_LIMIT_CURRENT_VALUE: u16 = 0x31;
/// Horizon SVC: read a ResourceLimit object's peak value (0x37).
pub const SVC_GET_RESOURCE_LIMIT_PEAK_VALUE: u16 = 0x37;
/// Horizon SVC: create a paired server/client session (0x40).
pub const SVC_CREATE_SESSION: u16 = 0x40;
/// Horizon SVC: accept a queued connection on a server port (0x41).
pub const SVC_ACCEPT_SESSION: u16 = 0x41;
/// Horizon SVC: reply and receive on server sessions/ports (0x43).
pub const SVC_REPLY_AND_RECEIVE: u16 = 0x43;
/// Horizon SVC: connect to a registered named port (0x1F).
pub const SVC_CONNECT_TO_NAMED_PORT: u16 = 0x1F;
/// Horizon SVC: send a synchronous IPC request (0x21).
pub const SVC_SEND_SYNC_REQUEST: u16 = 0x21;
/// Horizon SVC: send a synchronous IPC request through a page-aligned user buffer (0x22).
pub const SVC_SEND_SYNC_REQUEST_WITH_USER_BUFFER: u16 = 0x22;
/// Horizon SVC: send an asynchronous IPC request through a user buffer (0x23).
pub const SVC_SEND_ASYNC_REQUEST_WITH_USER_BUFFER: u16 = 0x23;
/// Horizon SVC: create a server/client port pair (0x70).
pub const SVC_CREATE_PORT: u16 = 0x70;
/// Horizon SVC: register a named server port (0x71).
pub const SVC_MANAGE_NAMED_PORT: u16 = 0x71;
/// Horizon SVC: connect through a client port handle (0x72).
pub const SVC_CONNECT_TO_PORT: u16 = 0x72;
/// Horizon SVC: create a ResourceLimit object (0x7D).
pub const SVC_CREATE_RESOURCE_LIMIT: u16 = 0x7D;
/// Horizon SVC: set a ResourceLimit object's configured value (0x7E).
pub const SVC_SET_RESOURCE_LIMIT_LIMIT_VALUE: u16 = 0x7E;
/// Horizon SVC number: close a kernel object handle.
pub const SVC_CLOSE_HANDLE: u16 = 0x16;
/// Horizon SVC number: map transfer memory into an address space.
pub const SVC_MAP_TRANSFER_MEMORY: u16 = 0x51;
/// Horizon SVC number: unmap transfer memory from an address space.
pub const SVC_UNMAP_TRANSFER_MEMORY: u16 = 0x52;
/// Horizon SVC number: query memory metadata.
pub const SVC_QUERY_MEMORY: u16 = 0x06;
/// Horizon SVC number: create a shared-memory object.
pub const SVC_CREATE_SHARED_MEMORY: u16 = 0x50;
/// Horizon SVC number: get a thread's core affinity.
pub const SVC_GET_THREAD_CORE_MASK: u16 = 0x0E;
/// Horizon SVC number: set a thread's core affinity.
pub const SVC_SET_THREAD_CORE_MASK: u16 = 0x0F;
/// Horizon SVC number: get the executing processor number.
pub const SVC_GET_CURRENT_PROCESSOR_NUMBER: u16 = 0x10;
/// Horizon SVC number: signal a writable event.
pub const SVC_SIGNAL_EVENT: u16 = 0x11;
/// Horizon SVC number: clear an event.
pub const SVC_CLEAR_EVENT: u16 = 0x12;
/// Horizon SVC number: reset an event signal.
pub const SVC_RESET_SIGNAL: u16 = 0x17;
/// Horizon SVC number: wait for one or more synchronization handles.
pub const SVC_WAIT_SYNCHRONIZATION: u16 = 0x18;
/// Horizon SVC number: cancel a thread's synchronization wait.
pub const SVC_CANCEL_SYNCHRONIZATION: u16 = 0x19;
/// Horizon SVC number: arbitrate a contended userspace mutex lock.
pub const SVC_ARBITRATE_LOCK: u16 = 0x1A;
/// Horizon SVC number: release a userspace mutex and hand off to a waiter.
pub const SVC_ARBITRATE_UNLOCK: u16 = 0x1B;
/// Horizon SVC number: atomically wait on a process-wide condition key.
pub const SVC_WAIT_PROCESS_WIDE_KEY_ATOMIC: u16 = 0x1C;
/// Horizon SVC number: wake process-wide condition-key waiters.
pub const SVC_SIGNAL_PROCESS_WIDE_KEY: u16 = 0x1D;
/// User mutex word bit indicating that arbitration waiters exist.
pub const ARBITRATION_WAITERS_BIT: u32 = 0x4000_0000;
/// Result: condition-variable wait timed out after mutex reacquisition.
pub const RESULT_TIMEOUT: u32 = 0xEA01;
/// Deterministic synthetic heap base used by this early process-layout model.
pub const DEFAULT_HEAP_BASE: u64 = 0x1000_0000;
/// Horizon heap allocation granularity (2 MiB).
pub const HEAP_ALIGNMENT: u64 = 0x20_0000;
/// Horizon maximum heap size (4 GiB).
pub const MAX_HEAP_SIZE: u64 = 0x1_0000_0000;
/// Default per-process managed memory budget (4 GiB).
pub const DEFAULT_PROCESS_MEMORY_LIMIT: u64 = MAX_GUEST_ADDRESS_SPACE;
/// Horizon result: success.
pub const RESULT_SUCCESS: u32 = 0;
/// Horizon result: invalid size or alignment.
pub const RESULT_INVALID_SIZE: u32 = 0xCA01;
/// Horizon result: invalid memory state.
pub const RESULT_INVALID_MEMORY_STATE: u32 = 0xD401;
/// Horizon result: invalid address.
pub const RESULT_INVALID_ADDRESS: u32 = 0xE601;
/// Horizon result: invalid handle.
pub const RESULT_INVALID_HANDLE: u32 = 0xE401;
/// Horizon result: timed out.
/// Horizon result: synchronization wait was interrupted.
pub const RESULT_INTERRUPTED: u32 = 0xEC01;
/// Horizon result: invalid event state.
pub const RESULT_INVALID_STATE: u32 = 0xFA01;
/// Horizon result: too many synchronization handles.
pub const RESULT_TOO_MANY_HANDLES: u32 = 0xEE01;
/// Highest supported Horizon thread priority value.
pub const MAX_THREAD_PRIORITY: u8 = 0x3F;
/// Valid Switch CPU core affinity bits for cores 0-3.
pub const VALID_CORE_AFFINITY_MASK: u64 = 0x0F;

/// A typed thread handle. Zero is never issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ThreadHandle(u32);

impl ThreadHandle {
    /// Returns the raw guest-visible handle value.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Reasons why a thread is blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitReason {
    /// The thread is waiting for a timer deadline.
    Sleep,
    /// The thread is blocked on a HIPC session request or reply.
    Ipc,
    /// The thread is waiting to acquire a kernel mutex.
    Mutex(u32),
    /// The thread is waiting for a kernel event.
    Event(u32),
    /// The thread is waiting on a Horizon synchronization handle set.
    Synchronization,
    /// The thread is waiting for a userspace mutex at this guest address.
    Arbitration(u64),
    /// The thread is waiting on a process-wide condition key.
    ProcessWideKey(u64),
}

/// Current lifecycle state of a kernel thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadState {
    /// Created but not yet started.
    Created,
    /// Eligible to be scheduled.
    Runnable,
    /// Currently executing on its assigned processor.
    Running,
    /// Blocked until an event, mutex hand-off or timer expiry.
    Waiting(WaitReason),
    /// Exited and no longer eligible for scheduling.
    Terminated,
}

/// Parameters required to create a Horizon thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadCreateInfo {
    /// Entry point address; it must be four-byte aligned.
    pub entry_pc: u64,
    /// Value passed to the entry point in X0.
    pub argument: u64,
    /// Initial stack top; it must be 16-byte aligned.
    pub stack_top: u64,
    /// Thread priority, where lower values have higher priority.
    pub priority: i32,
    /// Processor ID 0-3, or -2 to use the process default affinity.
    pub processor_id: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingWait {
    handles: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ArbitrationWaiter {
    thread: ThreadHandle,
    address: u64,
    tag: u32,
    result: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcessWideKeyWaiter {
    thread: ThreadHandle,
    key_address: u64,
    mutex_address: u64,
    tag: u32,
}

/// Typed guest-visible handle to a Horizon ResourceLimit object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceLimitHandle(u32);

impl ResourceLimitHandle {
    /// Returns the raw guest-visible handle value.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Resource categories accepted by Horizon ResourceLimit SVCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum LimitableResource {
    /// Maximum physical memory charge, in bytes.
    PhysicalMemoryMax = 0,
    /// Maximum number of process threads.
    ThreadCountMax = 1,
    /// Maximum number of process event objects.
    EventCountMax = 2,
    /// Maximum number of process transfer-memory objects.
    TransferMemoryCountMax = 3,
    /// Maximum number of process sessions.
    SessionCountMax = 4,
}

impl TryFrom<u32> for LimitableResource {
    type Error = KernelError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::PhysicalMemoryMax),
            1 => Ok(Self::ThreadCountMax),
            2 => Ok(Self::EventCountMax),
            3 => Ok(Self::TransferMemoryCountMax),
            4 => Ok(Self::SessionCountMax),
            _ => Err(KernelError::InvalidLimitableResource { value }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResourceLimitValue {
    limit: i64,
    current: i64,
    peak: i64,
}

impl ResourceLimitValue {
    const fn new(limit: i64) -> Self {
        Self {
            limit,
            current: 0,
            peak: 0,
        }
    }
}

#[derive(Debug, Clone)]
struct KernelResourceLimit {
    handle: ResourceLimitHandle,
    owner_process: ProcessId,
    values: [ResourceLimitValue; 5],
    attached_processes: usize,
    handle_open: bool,
}

impl KernelResourceLimit {
    fn new(handle: ResourceLimitHandle, owner_process: ProcessId) -> Self {
        Self {
            handle,
            owner_process,
            values: [
                ResourceLimitValue::new(MAX_GUEST_ADDRESS_SPACE as i64),
                ResourceLimitValue::new(i64::MAX),
                ResourceLimitValue::new(i64::MAX),
                ResourceLimitValue::new(i64::MAX),
                ResourceLimitValue::new(i64::MAX),
            ],
            attached_processes: 0,
            handle_open: true,
        }
    }

    fn value(&self, resource: LimitableResource) -> &ResourceLimitValue {
        &self.values[resource as usize]
    }

    fn value_mut(&mut self, resource: LimitableResource) -> &mut ResourceLimitValue {
        &mut self.values[resource as usize]
    }
}

/// A typed handle for a kernel-managed memory object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemoryHandle(u32);

impl MemoryHandle {
    /// Returns the raw guest-visible handle value.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Stable kernel process identity used to scope memory-object handles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessId(u64);

impl ProcessId {
    /// Constructs a process identity. Zero is reserved.
    pub const fn new(raw: u64) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    /// Returns the raw process identity.
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Rights carried by a process-local memory-object handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryHandleRights(u8);

impl MemoryHandleRights {
    /// Map the object into the process address space.
    pub const MAP: Self = Self(1);
    /// Unmap an existing mapping.
    pub const UNMAP: Self = Self(2);
    /// Duplicate the handle to another process.
    pub const DUPLICATE: Self = Self(4);
    /// Close this handle.
    pub const CLOSE: Self = Self(8);
    /// Standard rights for memory objects created by this kernel model.
    pub const ALL: Self = Self(15);

    /// Returns the raw right bits.
    pub const fn bits(self) -> u8 {
        self.0
    }

    const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessMemoryObject {
    Shared(u64),
    Transfer(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcessMemoryMapping {
    object: ProcessMemoryObject,
    address: u64,
    size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcessMemoryHandle {
    handle: MemoryHandle,
    object: ProcessMemoryObject,
    rights: MemoryHandleRights,
}

const MEBIBYTE: u64 = 1024 * 1024;
/// Default applet-pool ceiling in fixed 4 GiB mode.
pub const DEFAULT_APPLET_POOL_BYTES: u64 = 40 * MEBIBYTE;
/// Runtime working-set reservation, rounded to a page boundary and near 11.9 MiB.
pub const DEFAULT_SYSTEM_RUNTIME_RESERVE_BYTES: u64 = 3_046 * 4_096;
/// Uncommitted base heap budget for system mods and asset redirection.
pub const DEFAULT_SYSTEM_MOD_HEAP_BYTES: u64 = 32 * MEBIBYTE;
/// Total System-pool ceiling: runtime reserve plus the bounded base heap.
pub const DEFAULT_SYSTEM_POOL_BYTES: u64 =
    DEFAULT_SYSTEM_RUNTIME_RESERVE_BYTES + DEFAULT_SYSTEM_MOD_HEAP_BYTES;
/// Maximum temporary capacity that may be reallocated from Application.
pub const MAX_APPLICATION_TEMPORARY_BORROW_BYTES: u64 = 10 * MEBIBYTE;

/// Global memory pool charged for process-owned allocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryPoolKind {
    /// Main application and game allocations.
    Application,
    /// Applet UI, overlays and logos.
    Applet,
    /// Kernel runtime and bounded system/mod resources.
    System,
}

/// Configured global capacities for the fixed 4 GiB guest-memory model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryPoolLimits {
    /// Application-pool capacity.
    pub application_bytes: u64,
    /// Applet-pool capacity.
    pub applet_bytes: u64,
    /// System-pool capacity.
    pub system_bytes: u64,
}

impl MemoryPoolLimits {
    /// Returns the emulator's 4 GiB three-pool split.
    pub const fn four_gib_mode() -> Self {
        Self {
            application_bytes: MAX_GUEST_ADDRESS_SPACE
                - DEFAULT_APPLET_POOL_BYTES
                - DEFAULT_SYSTEM_POOL_BYTES,
            applet_bytes: DEFAULT_APPLET_POOL_BYTES,
            system_bytes: DEFAULT_SYSTEM_POOL_BYTES,
        }
    }

    /// Returns the sum of all configured pool capacities, or None on overflow.
    pub const fn total_bytes(self) -> Option<u64> {
        match self.application_bytes.checked_add(self.applet_bytes) {
            Some(application_and_applet) => application_and_applet.checked_add(self.system_bytes),
            None => None,
        }
    }
}

/// Current committed use of each global memory pool.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryPoolUsage {
    /// Application-pool bytes in use.
    pub application_bytes: u64,
    /// Applet-pool bytes in use.
    pub applet_bytes: u64,
    /// System-pool bytes in use.
    pub system_bytes: u64,
}

/// Opaque token for returning a temporary Application-pool capacity borrow.
#[must_use = "temporary pool capacity must be returned after transient work"]
#[derive(Debug, PartialEq, Eq)]
pub struct TemporaryMemoryBorrow {
    id: u64,
}

#[derive(Debug, Clone, Copy)]
struct TemporaryMemoryBorrowRecord {
    id: u64,
    target: MemoryPoolKind,
    bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct MemoryPoolBorrowUsage {
    applet_bytes: u64,
    system_bytes: u64,
}

impl MemoryPoolBorrowUsage {
    const fn total_bytes(self) -> u64 {
        self.applet_bytes.saturating_add(self.system_bytes)
    }
}

/// Per-process resource ceilings for separately charged memory categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessResourceLimits {
    /// Static executable image ceiling.
    pub static_code_bytes: u64,
    /// Resident stack ceiling.
    pub stack_bytes: u64,
    /// TLS ceiling.
    pub tls_bytes: u64,
    /// IPC-buffer ceiling.
    pub ipc_bytes: u64,
    /// Guest-visible GPU reservation ceiling.
    pub gpu_bytes: u64,
}

impl ProcessResourceLimits {
    /// Creates category limits bounded by the supplied aggregate process limit.
    pub const fn for_process_limit(memory_limit_bytes: u64) -> Self {
        Self {
            static_code_bytes: memory_limit_bytes,
            stack_bytes: memory_limit_bytes,
            tls_bytes: memory_limit_bytes,
            ipc_bytes: memory_limit_bytes,
            gpu_bytes: memory_limit_bytes,
        }
    }
}

/// Separately accounted non-heap resource category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessMemoryClass {
    /// Static executable pages.
    StaticCode,
    /// Resident thread stacks.
    Stack,
    /// Thread-local storage.
    Tls,
    /// Process IPC buffers.
    Ipc,
    /// Guest-visible GPU address-space reservation.
    Gpu,
}

#[derive(Debug, Clone, Copy)]
struct MemoryPoolAccountant {
    limits: MemoryPoolLimits,
    usage: MemoryPoolUsage,
    borrowed: MemoryPoolBorrowUsage,
}

impl MemoryPoolAccountant {
    const fn four_gib_mode() -> Self {
        Self {
            limits: MemoryPoolLimits::four_gib_mode(),
            usage: MemoryPoolUsage {
                application_bytes: 0,
                applet_bytes: 0,
                system_bytes: DEFAULT_SYSTEM_RUNTIME_RESERVE_BYTES,
            },
            borrowed: MemoryPoolBorrowUsage {
                applet_bytes: 0,
                system_bytes: 0,
            },
        }
    }

    const fn limit(&self, pool: MemoryPoolKind) -> u64 {
        match pool {
            MemoryPoolKind::Application => self
                .limits
                .application_bytes
                .saturating_sub(self.borrowed.total_bytes()),
            MemoryPoolKind::Applet => self
                .limits
                .applet_bytes
                .saturating_add(self.borrowed.applet_bytes),
            MemoryPoolKind::System => self
                .limits
                .system_bytes
                .saturating_add(self.borrowed.system_bytes),
        }
    }

    fn borrow_from_application(
        &mut self,
        target: MemoryPoolKind,
        bytes: u64,
    ) -> Result<(), KernelError> {
        if bytes == 0 || target == MemoryPoolKind::Application {
            return Err(KernelError::InvalidTemporaryMemoryBorrowTarget { pool: target });
        }
        let requested_borrow = self.borrowed.total_bytes().checked_add(bytes).ok_or(
            KernelError::TemporaryMemoryBorrowLimitExceeded {
                requested: u64::MAX,
                limit: MAX_APPLICATION_TEMPORARY_BORROW_BYTES,
            },
        )?;
        if requested_borrow > MAX_APPLICATION_TEMPORARY_BORROW_BYTES {
            return Err(KernelError::TemporaryMemoryBorrowLimitExceeded {
                requested: requested_borrow,
                limit: MAX_APPLICATION_TEMPORARY_BORROW_BYTES,
            });
        }
        let application_limit = self
            .limits
            .application_bytes
            .checked_sub(requested_borrow)
            .ok_or(KernelError::MemoryPoolLimitExceeded {
                pool: MemoryPoolKind::Application,
                requested: requested_borrow,
                limit: self.limits.application_bytes,
            })?;
        if self.usage.application_bytes > application_limit {
            return Err(KernelError::MemoryPoolLimitExceeded {
                pool: MemoryPoolKind::Application,
                requested: self.usage.application_bytes,
                limit: application_limit,
            });
        }

        match target {
            MemoryPoolKind::Application => {
                return Err(KernelError::InvalidTemporaryMemoryBorrowTarget { pool: target });
            }
            MemoryPoolKind::Applet => {
                self.borrowed.applet_bytes = self
                    .borrowed
                    .applet_bytes
                    .checked_add(bytes)
                    .ok_or(KernelError::AllocationFailed)?;
            }
            MemoryPoolKind::System => {
                self.borrowed.system_bytes = self
                    .borrowed
                    .system_bytes
                    .checked_add(bytes)
                    .ok_or(KernelError::AllocationFailed)?;
            }
        }
        Ok(())
    }

    fn return_to_application(
        &mut self,
        target: MemoryPoolKind,
        bytes: u64,
    ) -> Result<(), KernelError> {
        let current_borrow = match target {
            MemoryPoolKind::Application => {
                return Err(KernelError::InvalidTemporaryMemoryBorrowTarget { pool: target });
            }
            MemoryPoolKind::Applet => self.borrowed.applet_bytes,
            MemoryPoolKind::System => self.borrowed.system_bytes,
        };
        let remaining_borrow = current_borrow
            .checked_sub(bytes)
            .ok_or(KernelError::AllocationFailed)?;
        let base_limit = match target {
            MemoryPoolKind::Applet => self.limits.applet_bytes,
            MemoryPoolKind::System => self.limits.system_bytes,
            MemoryPoolKind::Application => {
                return Err(KernelError::InvalidTemporaryMemoryBorrowTarget { pool: target });
            }
        };
        let restored_limit = base_limit
            .checked_add(remaining_borrow)
            .ok_or(KernelError::AllocationFailed)?;
        if self.used(target) > restored_limit {
            return Err(KernelError::TemporaryMemoryBorrowInUse {
                pool: target,
                used: self.used(target),
                limit: restored_limit,
            });
        }
        match target {
            MemoryPoolKind::Application => {
                return Err(KernelError::InvalidTemporaryMemoryBorrowTarget { pool: target });
            }
            MemoryPoolKind::Applet => self.borrowed.applet_bytes = remaining_borrow,
            MemoryPoolKind::System => self.borrowed.system_bytes = remaining_borrow,
        }
        Ok(())
    }

    const fn used(&self, pool: MemoryPoolKind) -> u64 {
        match pool {
            MemoryPoolKind::Application => self.usage.application_bytes,
            MemoryPoolKind::Applet => self.usage.applet_bytes,
            MemoryPoolKind::System => self.usage.system_bytes,
        }
    }

    fn set_used(&mut self, pool: MemoryPoolKind, bytes: u64) {
        match pool {
            MemoryPoolKind::Application => self.usage.application_bytes = bytes,
            MemoryPoolKind::Applet => self.usage.applet_bytes = bytes,
            MemoryPoolKind::System => self.usage.system_bytes = bytes,
        }
    }

    fn reserve(&mut self, pool: MemoryPoolKind, bytes: u64) -> Result<(), KernelError> {
        let requested =
            self.used(pool)
                .checked_add(bytes)
                .ok_or(KernelError::MemoryPoolLimitExceeded {
                    pool,
                    requested: u64::MAX,
                    limit: self.limit(pool),
                })?;
        if requested > self.limit(pool) {
            return Err(KernelError::MemoryPoolLimitExceeded {
                pool,
                requested,
                limit: self.limit(pool),
            });
        }
        self.set_used(pool, requested);
        Ok(())
    }

    fn release(&mut self, pool: MemoryPoolKind, bytes: u64) -> Result<(), KernelError> {
        let remaining = self
            .used(pool)
            .checked_sub(bytes)
            .ok_or(KernelError::AllocationFailed)?;
        self.set_used(pool, remaining);
        Ok(())
    }

    fn set_limits(&mut self, limits: MemoryPoolLimits) -> Result<(), KernelError> {
        let total = limits
            .total_bytes()
            .ok_or(KernelError::ProcessMemoryLimitExceeded {
                requested: u64::MAX,
                limit: MAX_GUEST_ADDRESS_SPACE,
            })?;
        if total > MAX_GUEST_ADDRESS_SPACE {
            return Err(KernelError::ProcessMemoryLimitExceeded {
                requested: total,
                limit: MAX_GUEST_ADDRESS_SPACE,
            });
        }

        let borrowed_total = self.borrowed.total_bytes();
        let effective_application_limit = limits
            .application_bytes
            .checked_sub(borrowed_total)
            .ok_or(KernelError::MemoryPoolLimitExceeded {
                pool: MemoryPoolKind::Application,
                requested: borrowed_total,
                limit: limits.application_bytes,
            })?;
        for pool in [
            MemoryPoolKind::Application,
            MemoryPoolKind::Applet,
            MemoryPoolKind::System,
        ] {
            let requested = self.used(pool);
            let limit = match pool {
                MemoryPoolKind::Application => effective_application_limit,
                MemoryPoolKind::Applet => limits
                    .applet_bytes
                    .saturating_add(self.borrowed.applet_bytes),
                MemoryPoolKind::System => limits
                    .system_bytes
                    .saturating_add(self.borrowed.system_bytes),
            };
            if requested > limit {
                return Err(KernelError::MemoryPoolLimitExceeded {
                    pool,
                    requested,
                    limit,
                });
            }
        }
        self.limits = limits;
        Ok(())
    }
}

/// Process-owned memory accounting and memory-object handle table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelProcess {
    id: ProcessId,
    handles: Vec<ProcessMemoryHandle>,
    mappings: Vec<ProcessMemoryMapping>,
    memory_limit_bytes: u64,
    memory_pool: MemoryPoolKind,
    resource_limits: ProcessResourceLimits,
    static_code_bytes: u64,
    stack_bytes: u64,
    tls_bytes: u64,
    ipc_bytes: u64,
    gpu_bytes: u64,
    system_resource_bytes: u64,
    resource_limit: Option<ResourceLimitHandle>,
    owned_memory_bytes: u64,
    mapped_memory_bytes: u64,
    heap_base: u64,
    heap_size: u64,
    exited: bool,
}

impl KernelProcess {
    fn new(id: ProcessId, memory_limit_bytes: u64, memory_pool: MemoryPoolKind) -> Self {
        Self {
            id,
            handles: Vec::new(),
            mappings: Vec::new(),
            memory_limit_bytes,
            memory_pool,
            resource_limits: ProcessResourceLimits::for_process_limit(memory_limit_bytes),
            static_code_bytes: 0,
            stack_bytes: 0,
            tls_bytes: 0,
            ipc_bytes: 0,
            gpu_bytes: 0,
            system_resource_bytes: 0,
            resource_limit: None,
            owned_memory_bytes: 0,
            mapped_memory_bytes: 0,
            heap_base: DEFAULT_HEAP_BASE,
            heap_size: 0,
            exited: false,
        }
    }

    /// Returns the process identity.
    pub const fn id(&self) -> ProcessId {
        self.id
    }

    /// Returns the configured memory resource limit.
    pub const fn memory_limit_bytes(&self) -> u64 {
        self.memory_limit_bytes
    }

    /// Returns logical memory owned by this process, plus remote mappings.
    pub const fn memory_usage_bytes(&self) -> u64 {
        self.owned_memory_bytes
            .saturating_add(self.mapped_memory_bytes)
            .saturating_add(self.heap_size)
            .saturating_add(self.static_code_bytes)
            .saturating_add(self.stack_bytes)
            .saturating_add(self.tls_bytes)
            .saturating_add(self.ipc_bytes)
            .saturating_add(self.gpu_bytes)
            .saturating_add(self.system_resource_bytes)
    }

    /// Returns the number of process-local memory-object handles.
    pub fn memory_handle_count(&self) -> usize {
        self.handles.len()
    }

    /// Returns the process heap base and currently committed size.
    pub const fn heap(&self) -> (u64, u64) {
        (self.heap_base, self.heap_size)
    }

    /// Returns whether this process has exited.
    pub const fn is_exited(&self) -> bool {
        self.exited
    }

    /// Returns the number of active memory mappings owned by this process.
    pub fn memory_mapping_count(&self) -> usize {
        self.mappings.len()
    }

    /// Returns the global pool assigned to this process.
    pub const fn memory_pool(&self) -> MemoryPoolKind {
        self.memory_pool
    }

    /// Returns the configured per-category resource limits.
    pub const fn resource_limits(&self) -> ProcessResourceLimits {
        self.resource_limits
    }

    /// Returns currently charged bytes in one non-heap category.
    pub const fn resource_usage(&self, class: ProcessMemoryClass) -> u64 {
        match class {
            ProcessMemoryClass::StaticCode => self.static_code_bytes,
            ProcessMemoryClass::Stack => self.stack_bytes,
            ProcessMemoryClass::Tls => self.tls_bytes,
            ProcessMemoryClass::Ipc => self.ipc_bytes,
            ProcessMemoryClass::Gpu => self.gpu_bytes,
        }
    }

    /// Returns bytes charged for this process's NPDM system-resource heap.
    pub const fn system_resource_bytes(&self) -> u64 {
        self.system_resource_bytes
    }

    fn resource_limit(&self, class: ProcessMemoryClass) -> u64 {
        match class {
            ProcessMemoryClass::StaticCode => self.resource_limits.static_code_bytes,
            ProcessMemoryClass::Stack => self.resource_limits.stack_bytes,
            ProcessMemoryClass::Tls => self.resource_limits.tls_bytes,
            ProcessMemoryClass::Ipc => self.resource_limits.ipc_bytes,
            ProcessMemoryClass::Gpu => self.resource_limits.gpu_bytes,
        }
    }

    fn set_resource_usage(&mut self, class: ProcessMemoryClass, bytes: u64) {
        match class {
            ProcessMemoryClass::StaticCode => self.static_code_bytes = bytes,
            ProcessMemoryClass::Stack => self.stack_bytes = bytes,
            ProcessMemoryClass::Tls => self.tls_bytes = bytes,
            ProcessMemoryClass::Ipc => self.ipc_bytes = bytes,
            ProcessMemoryClass::Gpu => self.gpu_bytes = bytes,
        }
    }
}

#[derive(Clone)]
struct KernelSharedMemoryObject {
    id: u64,
    owner: ProcessId,
    memory: SharedMemory,
    handle_count: usize,
}

#[derive(Clone)]
struct KernelTransferMemoryObject {
    id: u64,
    owner: ProcessId,
    memory: TransferMemory,
    handle_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IpcRequestSubmission {
    session_handle: u32,
    client_thread: Option<ThreadHandle>,
    client_buffer_address: u64,
    client_buffer_size: usize,
    client_tls_address: u64,
    async_event_handle: Option<EventHandle>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KernelIpcRequest {
    id: u64,
    client_process_id: ProcessId,
    server_process_id: ProcessId,
    client_thread: Option<ThreadHandle>,
    client_tls_address: u64,
    client_buffer_address: u64,
    client_buffer_size: usize,
    async_event_handle: Option<EventHandle>,
    client_cancelled: bool,
    message: Vec<u8>,
    domain: Option<KernelIpcDomainRequest>,
    map_buffers: Vec<KernelIpcMapBuffer>,
    pointer_buffers: Vec<KernelIpcPointerBuffer>,
    client_receive_list: IpcReceiveListSpec,
    ipc_charge_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KernelIpcDomainRequest {
    target_object_id: u32,
    request_kind: ipc::CmifDomainRequestKind,
    input_objects: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KernelIpcMapBuffer {
    descriptor: ipc::MapDescriptor,
    client_address: u64,
    client_offset: usize,
    size: usize,
    allocation_size: usize,
    input_data: Option<Vec<u8>>,
    server_base: Option<u64>,
    server_address: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KernelIpcPointerBuffer {
    descriptor: ipc::PointerDescriptor,
    input_data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IpcReceiveListSpec {
    count: u8,
    entries: Vec<ipc::ReceiveListDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingIpcBufferWrite {
    client_address: u64,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingIpcResponse {
    request_id: u64,
    message_address: u64,
    message: Vec<u8>,
    buffer_writes: Vec<PendingIpcBufferWrite>,
    svc_result: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingAsyncIpcResponse {
    client_process_id: ProcessId,
    message_address: u64,
    message: Vec<u8>,
    buffer_writes: Vec<PendingIpcBufferWrite>,
    event_handle: EventHandle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingIpcWait {
    handles: Vec<u32>,
    tls_address: u64,
    index_address: u64,
    receive_list: IpcReceiveListSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpcTransferredHandle {
    Memory(u32),
    Event(EventHandle),
}

struct IpcHandleTransfer<'a> {
    copy_handles: &'a [u32],
    copy_offsets: &'a [usize],
    move_handles: &'a [u32],
    move_offsets: &'a [usize],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KernelPortObject {
    id: u64,
    owner_process_id: ProcessId,
    server_handle: u32,
    client_handle: Option<u32>,
    server_open: bool,
    client_open: bool,
    name: Option<String>,
    /// None permits all processes; Some is an explicit allow-list.
    allowed_clients: Option<Vec<ProcessId>>,
    max_sessions: usize,
    is_light: bool,
    pending_sessions: VecDeque<u64>,
    sessions: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KernelSessionObject {
    id: u64,
    owner_process_id: ProcessId,
    server_process_id: ProcessId,
    client_process_id: ProcessId,
    server_handle: u32,
    client_handle: u32,
    server_open: bool,
    client_open: bool,
    is_light: bool,
    name: u64,
    port_id: Option<u64>,
    domain_enabled: bool,
    domain_objects: Vec<u32>,
    next_domain_object_id: u32,
    pending_requests: VecDeque<KernelIpcRequest>,
    active_request: Option<KernelIpcRequest>,
}

/// A typed handle for a kernel event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventHandle(u32);

impl EventHandle {
    /// Returns the raw guest-visible handle value.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// A kernel-managed guest thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelThread {
    handle: ThreadHandle,
    process_id: ProcessId,
    entry_pc: u64,
    argument: u64,
    stack_top: u64,
    priority: u8,
    affinity_mask: u64,
    state: ThreadState,
    ready_order: u64,
    wake_deadline_ns: Option<u64>,
    pending_wait: Option<PendingWait>,
    pending_svc_result: Option<(u32, u64)>,
    thread_local_region: Option<u64>,
    pending_ipc_wait: Option<PendingIpcWait>,
    pending_ipc_incoming: Option<(u64, u64)>,
    pending_ipc_response: Option<PendingIpcResponse>,
    cancel_sync_pending: bool,
}

impl KernelThread {
    /// Returns this thread's guest-visible handle.
    pub const fn handle(&self) -> ThreadHandle {
        self.handle
    }
    /// Returns the process that owns this thread.
    pub const fn process_id(&self) -> ProcessId {
        self.process_id
    }
    /// Returns its entry address.
    pub const fn entry_pc(&self) -> u64 {
        self.entry_pc
    }
    /// Returns its entry-point argument.
    pub const fn argument(&self) -> u64 {
        self.argument
    }
    /// Returns the configured stack top.
    pub const fn stack_top(&self) -> u64 {
        self.stack_top
    }
    /// Returns the thread priority.
    pub const fn priority(&self) -> u8 {
        self.priority
    }
    /// Returns the processor affinity mask.
    pub const fn affinity_mask(&self) -> u64 {
        self.affinity_mask
    }
    /// Returns the current lifecycle state.
    pub const fn state(&self) -> ThreadState {
        self.state
    }
}

/// Kernel failures. These are internal typed errors, not Horizon Result codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelError {
    /// The entry PC is not AArch64 instruction aligned.
    MisalignedEntry {
        /// Misaligned instruction entry address.
        entry_pc: u64,
    },
    /// The stack top is not 16-byte aligned or is zero.
    InvalidStackTop {
        /// Rejected initial stack pointer.
        stack_top: u64,
    },
    /// Priority is outside the supported 0-63 interval.
    InvalidPriority {
        /// Rejected guest priority value.
        priority: i32,
    },
    /// Processor ID is not 0-3 or -2.
    InvalidProcessorId {
        /// Rejected processor identifier.
        processor_id: i32,
    },
    /// Processor affinity is empty or contains unsupported bits.
    InvalidAffinityMask {
        /// Rejected core-affinity bit mask.
        mask: u64,
    },
    /// The requested handle does not exist.
    InvalidThreadHandle {
        /// Rejected guest-visible thread handle.
        handle: u32,
    },
    /// The operation is invalid for the thread lifecycle state.
    InvalidThreadState {
        /// Handle of the thread in the invalid state.
        handle: u32,
        /// Current lifecycle state of the thread.
        state: ThreadState,
    },
    /// No current thread exists for an operation that requires one.
    NoCurrentThread,
    /// Sleep duration is negative and not a defined yield value.
    InvalidSleepDuration {
        /// Rejected duration in nanoseconds.
        nanoseconds: i64,
    },
    /// Guest-visible thread handle space is exhausted.
    HandleSpaceExhausted,
    /// Scheduler ordering counter overflowed.
    SchedulerSequenceOverflow,
    /// Kernel clock cannot move backwards.
    ClockMovedBackwards {
        /// Current kernel clock value.
        current_ns: u64,
        /// Rejected requested kernel clock value.
        requested_ns: u64,
    },
    /// A guest SVC register operation failed.
    Cpu(CpuError),
    /// A synchronization operation was attempted by a non-owner.
    MutexNotOwned,
    /// Recursive acquisition of the same non-recursive mutex was attempted.
    RecursiveMutexLock,
    /// A synchronization queue could not grow.
    AllocationFailed,
    /// An event handle cannot close or move while a wait or async request uses it.
    EventHandleBusy {
        /// Event handle that remains in use.
        handle: u32,
    },
    /// A guest-memory SVC requires an attached guest address space.
    MemoryUnavailable,
    /// A process identity is not registered with the kernel.
    InvalidProcessId {
        /// Rejected process identifier.
        id: u64,
    },
    /// A process identity is already registered.
    ProcessAlreadyExists {
        /// Duplicate process identifier.
        id: u64,
    },
    /// A process memory resource limit would be exceeded.
    ProcessMemoryLimitExceeded {
        /// Requested total memory usage in bytes.
        requested: u64,
        /// Configured process memory limit in bytes.
        limit: u64,
    },

    /// A global memory pool would exceed its configured capacity.
    MemoryPoolLimitExceeded {
        /// Pool that could not satisfy the reservation.
        pool: MemoryPoolKind,
        /// Requested total pool use after reservation.
        requested: u64,
        /// Configured pool capacity.
        limit: u64,
    },
    /// A process-specific memory category would exceed its resource ceiling.
    ProcessResourceLimitExceeded {
        /// Process whose resource limit was exceeded.
        process_id: u64,
        /// Memory category whose limit was exceeded.
        class: ProcessMemoryClass,
        /// Requested category use after reservation.
        requested: u64,
        /// Configured category capacity.
        limit: u64,
    },

    /// A temporary borrow requested an invalid destination pool.

    /// A session endpoint handle is not owned by the caller or is already closed.
    InvalidSessionHandle {
        /// Rejected session endpoint handle.
        handle: u32,
    },
    /// A domain operation targets a session that has not entered domain mode.
    SessionNotInDomain {
        /// Rejected session endpoint.
        handle: u32,
    },
    /// A domain object identifier is not live in this session.
    InvalidDomainObjectId {
        /// Session endpoint receiving the request.
        session_handle: u32,
        /// Rejected object identifier.
        object_id: u32,
    },
    /// The HIPC manager command is not implemented by this kernel.
    UnsupportedIpcManagerCommand {
        /// Rejected manager command identifier.
        command_id: u32,
    },
    /// A port handle is invalid for the calling process or endpoint role.
    InvalidPortHandle {
        /// Rejected port handle.
        handle: u32,
    },
    /// A named port string is invalid or is not registered.
    InvalidPortName,
    /// The current process is not authorized to connect to a named port.
    NamedPortAccessDenied {
        /// Process that attempted the connection.
        process_id: u64,
        /// Named port whose policy denied the connection.
        port_name: String,
    },
    /// The requested named port is already registered.
    PortNameAlreadyRegistered,
    /// A server port has no queued connection to accept.
    NoPendingSession,
    /// A port has reached its configured active-session capacity.
    PortSessionLimitReached {
        /// Configured maximum session count.
        limit: usize,
    },
    /// The HIPC/CMIF message is malformed or exceeds supported transport features.
    IpcFormat(ipc::IpcFormatError),
    /// The current thread has no configured ThreadLocalRegion.
    ThreadLocalRegionUnavailable,
    /// A ThreadLocalRegion address is not aligned to the required 0x200 bytes.
    InvalidThreadLocalRegion {
        /// Rejected guest virtual address.
        address: u64,
    },
    /// The session has no live remote endpoint.
    SessionRemoteClosed,
    /// The session has no active request to reply to.
    NoActiveSessionRequest,
    /// The current transport path cannot process pointer or receive-list descriptors.
    UnsupportedIpcDescriptors,
    /// A user IPC command buffer address is not 4 KiB aligned.
    InvalidIpcUserBufferAddress {
        /// Rejected guest virtual address.
        address: u64,
    },
    /// A user IPC command buffer size is zero or not 4 KiB aligned.
    InvalidIpcUserBufferSize {
        /// Rejected byte length.
        size: u64,
    },
    /// A HIPC pointer buffer cannot be placed in the receiver's advertised receive list.
    IpcPointerReceiveListExhausted {
        /// Requested pointer-transfer size.
        size: usize,
    },
    /// A pointer-buffer address range is outside its process address space.
    IpcPointerBufferOutOfRange {
        /// First byte of the rejected range.
        address: u64,
        /// Requested byte length.
        size: usize,
    },
    /// A pointer-buffer page lacks the access required by the transfer direction.
    IpcPointerBufferPermissionDenied {
        /// First rejected guest page.
        address: u64,
        /// Actual read/write permission bits.
        actual: u8,
        /// Required read/write permission bits.
        required: u8,
    },
    /// An IPC map-buffer range is outside the client address space.
    IpcBufferOutOfRange {
        /// First byte of the rejected client range.
        address: u64,
        /// Requested byte length.
        size: u64,
    },
    /// The source page state does not permit the requested IPC map transfer.
    IpcBufferStateDenied {
        /// First rejected client address.
        address: u64,
        /// Actual Horizon memory-state flags.
        actual: u32,
        /// Required IPC permission flag.
        required: u32,
    },
    /// The source page does not grant the permissions required by its map kind.
    IpcBufferPermissionDenied {
        /// First rejected client address.
        address: u64,
        /// Actual read/write permission bits.
        actual: u8,
        /// Required read/write permission bits.
        required: u8,
    },
    /// The current transport path cannot transfer native HIPC copy/move handles.
    UnsupportedIpcHandles,
    /// An IPC response does not contain a valid SFCO CMIF reply header.
    InvalidCmifReply,
    /// A ResourceLimit handle is not registered with the kernel.
    InvalidResourceLimitHandle {
        /// Rejected guest-visible ResourceLimit handle.
        handle: u32,
    },
    /// A LimitableResource numeric value is outside the supported enum.
    InvalidLimitableResource {
        /// Rejected numeric resource selector.
        value: u32,
    },
    /// A configured ResourceLimit value cannot be negative.
    InvalidResourceLimitValue {
        /// Rejected signed limit value.
        value: i64,
    },
    /// A ResourceLimit cannot be reduced below its current use.
    ResourceLimitBelowCurrent {
        /// Resource whose limit cannot be reduced.
        resource: LimitableResource,
        /// Requested new limit.
        requested: i64,
        /// Current resource use.
        current: i64,
    },
    /// Resource use would exceed its attached ResourceLimit.
    ResourceLimitExceeded {
        /// Resource whose limit would be exceeded.
        resource: LimitableResource,
        /// Requested resource value after reservation.
        requested: i64,
        /// Configured resource limit.
        limit: i64,
    },
    /// A process already has a ResourceLimit object attached.
    ProcessResourceLimitAlreadyAttached {
        /// Process receiving the duplicate attachment.
        process_id: u64,
    },
    /// The ResourceLimit object is owned by a different process.
    ResourceLimitOwnerMismatch {
        /// Process which owns the ResourceLimit handle.
        owner_process_id: u64,
        /// Process requesting access to the handle.
        caller_process_id: u64,
    },
    /// A temporary borrow requested an invalid destination pool.
    InvalidTemporaryMemoryBorrowTarget {
        /// Pool supplied as the borrow destination.
        pool: MemoryPoolKind,
    },
    /// Global temporary borrowing from Application exceeded its configured cap.
    TemporaryMemoryBorrowLimitExceeded {
        /// Aggregate borrowed bytes after the requested lease.
        requested: u64,
        /// Maximum permitted temporary borrow.
        limit: u64,
    },
    /// Borrowed capacity cannot be returned while destination-pool use exceeds its base limit.
    TemporaryMemoryBorrowInUse {
        /// Pool whose use still depends on borrowed capacity.
        pool: MemoryPoolKind,
        /// Current destination-pool use.
        used: u64,
        /// Capacity available after returning this borrow.
        limit: u64,
    },
    /// A temporary memory-borrow token is not active.
    InvalidTemporaryMemoryBorrow {
        /// Rejected borrow identifier.
        id: u64,
    },
    /// A memory-object handle is not present in the calling process table.
    InvalidMemoryHandle {
        /// Rejected process-local memory handle.
        handle: u32,
    },
    /// The supplied guest address space belongs to a different process.
    AddressSpaceProcessMismatch {
        /// Process expected by the SVC dispatcher.
        expected: u64,
        /// Process identity attached to the guest address space.
        actual: u64,
    },
    /// A process-local memory-object handle does not grant the requested right.
    MemoryHandleRightsViolation {
        /// Handle that lacks the required right.
        handle: u32,
    },
    /// A memory object cannot be released while mappings or handles remain.
    MemoryObjectBusy {
        /// Handle that still has dependent mappings or references.
        handle: u32,
    },
    /// A process cannot be destroyed while it is current or owns live resources.
    ProcessBusy {
        /// Process that still owns live resources.
        id: u64,
    },
    /// The requested event handle does not exist.
    InvalidEventHandle {
        /// Rejected guest-visible event handle.
        handle: u32,
    },
    /// WaitSynchronization received an invalid handle count.
    InvalidWaitCount {
        /// Number of handles supplied by the guest.
        count: i32,
    },
    /// WaitSynchronization received an unsupported negative timeout.
    InvalidWaitTimeout {
        /// Requested timeout in nanoseconds.
        timeout_ns: i64,
    },
    /// Guest memory access failed.
    Memory(MemoryError),
}

impl fmt::Display for KernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MisalignedEntry { entry_pc } => {
                write!(f, "thread entry {entry_pc:#x} is misaligned")
            }
            Self::InvalidStackTop { stack_top } => {
                write!(f, "thread stack top {stack_top:#x} is invalid")
            }
            Self::InvalidPriority { priority } => {
                write!(f, "thread priority {priority} is outside 0..=63")
            }
            Self::InvalidProcessorId { processor_id } => {
                write!(f, "processor ID {processor_id} is unsupported")
            }
            Self::InvalidAffinityMask { mask } => {
                write!(f, "processor affinity mask {mask:#x} is invalid")
            }
            Self::InvalidThreadHandle { handle } => {
                write!(f, "thread handle {handle:#x} does not exist")
            }
            Self::InvalidThreadState { handle, state } => {
                write!(f, "thread {handle:#x} cannot operate in {state:?}")
            }
            Self::NoCurrentThread => f.write_str("there is no currently running thread"),
            Self::InvalidSleepDuration { nanoseconds } => {
                write!(f, "sleep duration {nanoseconds} ns is invalid")
            }
            Self::HandleSpaceExhausted => f.write_str("thread handle space is exhausted"),
            Self::SchedulerSequenceOverflow => {
                f.write_str("scheduler ordering sequence overflowed")
            }
            Self::ClockMovedBackwards {
                current_ns,
                requested_ns,
            } => write!(
                f,
                "kernel clock cannot move backwards from {current_ns} to {requested_ns}"
            ),
            Self::Cpu(error) => write!(f, "CPU context error: {error}"),
            Self::MutexNotOwned => f.write_str("mutex is not owned by the calling thread"),
            Self::RecursiveMutexLock => {
                f.write_str("recursive acquisition of a non-recursive mutex")
            }
            Self::AllocationFailed => f.write_str("synchronization queue allocation failed"),
            Self::EventHandleBusy { handle } => {
                write!(f, "event handle {handle:#x} is in use")
            }
            Self::MemoryUnavailable => f.write_str("guest memory is required for this SVC"),
            Self::InvalidProcessId { id } => write!(f, "process {id} does not exist"),
            Self::ProcessAlreadyExists { id } => write!(f, "process {id} already exists"),
            Self::ProcessMemoryLimitExceeded { requested, limit } => write!(
                f,
                "process memory request {requested} exceeds its {limit}-byte limit"
            ),

            Self::MemoryPoolLimitExceeded {
                pool,
                requested,
                limit,
            } => write!(
                f,
                "{pool:?} memory pool request {requested} exceeds its {limit}-byte limit"
            ),
            Self::ProcessResourceLimitExceeded {
                process_id,
                class,
                requested,
                limit,
            } => write!(
                f,
                "process {process_id} {class:?} request {requested} exceeds its {limit}-byte resource limit"
            ),

            Self::InvalidSessionHandle { handle } => {
                write!(f, "session endpoint handle {handle:#x} is invalid")
            }
            Self::SessionNotInDomain { handle } => {
                write!(f, "session endpoint {handle:#x} is not in domain mode")
            }
            Self::InvalidDomainObjectId {
                session_handle,
                object_id,
            } => write!(
                f,
                "domain object {object_id:#x} is not live in session {session_handle:#x}"
            ),
            Self::UnsupportedIpcManagerCommand { command_id } => {
                write!(f, "HIPC manager command {command_id} is not supported")
            }
            Self::InvalidPortHandle { handle } => {
                write!(
                    f,
                    "port handle {handle:#x} is invalid for the current process"
                )
            }
            Self::InvalidPortName => write!(f, "named port is missing or has an invalid name"),
            Self::NamedPortAccessDenied {
                process_id,
                port_name,
            } => write!(
                f,
                "process {process_id} is not authorized to connect to named port {port_name}"
            ),
            Self::PortNameAlreadyRegistered => write!(f, "named port is already registered"),
            Self::InvalidThreadLocalRegion { address } => {
                write!(
                    f,
                    "ThreadLocalRegion {address:#x} is not 0x200-byte aligned"
                )
            }
            Self::NoPendingSession => write!(f, "server port has no pending session"),
            Self::PortSessionLimitReached { limit } => {
                write!(f, "port has reached its {limit}-session capacity")
            }
            Self::IpcFormat(error) => write!(f, "invalid HIPC/CMIF message: {error}"),
            Self::ThreadLocalRegionUnavailable => {
                write!(f, "current thread has no configured ThreadLocalRegion")
            }
            Self::SessionRemoteClosed => write!(f, "session remote endpoint is closed"),
            Self::NoActiveSessionRequest => write!(f, "session has no active request to reply to"),
            Self::UnsupportedIpcDescriptors => {
                write!(
                    f,
                    "HIPC pointer and receive-list descriptors are not supported by this transport path"
                )
            }
            Self::InvalidIpcUserBufferAddress { address } => {
                write!(
                    f,
                    "IPC user buffer address {address:#x} is not 4 KiB aligned"
                )
            }
            Self::InvalidIpcUserBufferSize { size } => {
                write!(
                    f,
                    "IPC user buffer size {size:#x} is invalid or not 4 KiB aligned"
                )
            }
            Self::IpcPointerReceiveListExhausted { size } => write!(
                f,
                "HIPC receive list has no buffer for a {size:#x}-byte pointer transfer"
            ),
            Self::IpcPointerBufferOutOfRange { address, size } => write!(
                f,
                "HIPC pointer range {address:#x}+{size:#x} is outside the process address space"
            ),
            Self::IpcPointerBufferPermissionDenied {
                address,
                actual,
                required,
            } => write!(
                f,
                "HIPC pointer page {address:#x} has permissions {actual:#x}, requires {required:#x}"
            ),
            Self::IpcBufferOutOfRange { address, size } => write!(
                f,
                "IPC buffer range {address:#x}+{size:#x} is outside the client address space"
            ),
            Self::IpcBufferStateDenied {
                address,
                actual,
                required,
            } => write!(
                f,
                "IPC buffer page {address:#x} has memory state {actual:#x}, missing {required:#x}"
            ),
            Self::IpcBufferPermissionDenied {
                address,
                actual,
                required,
            } => write!(
                f,
                "IPC buffer page {address:#x} has permissions {actual:#x}, requires {required:#x}"
            ),
            Self::UnsupportedIpcHandles => {
                write!(
                    f,
                    "HIPC native handle transfer is not yet supported by this transport path"
                )
            }
            Self::InvalidCmifReply => {
                write!(f, "IPC response does not contain a valid SFCO CMIF header")
            }
            Self::InvalidResourceLimitHandle { handle } => {
                write!(f, "ResourceLimit handle {handle:#x} does not exist")
            }
            Self::InvalidLimitableResource { value } => {
                write!(f, "LimitableResource value {value} is invalid")
            }
            Self::InvalidResourceLimitValue { value } => {
                write!(f, "ResourceLimit value {value} cannot be negative")
            }
            Self::ResourceLimitBelowCurrent {
                resource,
                requested,
                current,
            } => write!(
                f,
                "cannot set {resource:?} limit to {requested}; current use is {current}"
            ),
            Self::ResourceLimitExceeded {
                resource,
                requested,
                limit,
            } => write!(
                f,
                "{resource:?} reservation {requested} exceeds its ResourceLimit {limit}"
            ),
            Self::ProcessResourceLimitAlreadyAttached { process_id } => {
                write!(
                    f,
                    "process {process_id} already has a ResourceLimit attached"
                )
            }
            Self::ResourceLimitOwnerMismatch {
                owner_process_id,
                caller_process_id,
            } => write!(
                f,
                "ResourceLimit belongs to process {owner_process_id}, not caller {caller_process_id}"
            ),
            Self::InvalidTemporaryMemoryBorrowTarget { pool } => {
                write!(
                    f,
                    "{pool:?} cannot be a temporary Application-pool borrow target"
                )
            }
            Self::TemporaryMemoryBorrowLimitExceeded { requested, limit } => write!(
                f,
                "temporary Application-pool borrow {requested} exceeds its {limit}-byte cap"
            ),
            Self::TemporaryMemoryBorrowInUse { pool, used, limit } => write!(
                f,
                "cannot return temporary capacity from {pool:?}: {used} bytes remain in use, limit after return is {limit}"
            ),
            Self::InvalidTemporaryMemoryBorrow { id } => {
                write!(f, "temporary memory-borrow token {id} is not active")
            }
            Self::InvalidMemoryHandle { handle } => {
                write!(
                    f,
                    "memory handle {handle:#x} does not exist in this process"
                )
            }
            Self::MemoryHandleRightsViolation { handle } => {
                write!(
                    f,
                    "memory handle {handle:#x} does not grant the requested right"
                )
            }
            Self::AddressSpaceProcessMismatch { expected, actual } => write!(
                f,
                "address space belongs to process {actual}, not active process {expected}"
            ),
            Self::MemoryObjectBusy { handle } => {
                write!(f, "memory object handle {handle:#x} is still in use")
            }
            Self::ProcessBusy { id } => write!(f, "process {id} still owns live resources"),
            Self::InvalidEventHandle { handle } => {
                write!(f, "event handle {handle:#x} does not exist")
            }
            Self::InvalidWaitCount { count } => {
                write!(f, "synchronization handle count {count} is invalid")
            }
            Self::InvalidWaitTimeout { timeout_ns } => {
                write!(f, "synchronization timeout {timeout_ns} ns is invalid")
            }
            Self::Memory(error) => write!(f, "guest-memory error: {error}"),
        }
    }
}

impl std::error::Error for KernelError {}
impl From<CpuError> for KernelError {
    fn from(error: CpuError) -> Self {
        Self::Cpu(error)
    }
}

impl From<MemoryError> for KernelError {
    fn from(error: MemoryError) -> Self {
        Self::Memory(error)
    }
}
impl From<ipc::IpcFormatError> for KernelError {
    fn from(error: ipc::IpcFormatError) -> Self {
        Self::IpcFormat(error)
    }
}

/// Effect of dispatching a single SVC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SvcAction {
    /// The call completed and the current thread may continue.
    Returned,
    /// The scheduler should select another runnable thread.
    Reschedule,
    /// The current process requested termination.
    ExitProcess,
    /// The SVC number is not implemented by this kernel layer.
    Unhandled {
        /// SVC immediate that this kernel layer does not implement.
        immediate: u16,
    },
}

/// Horizon thread scheduler and initial SVC dispatcher.
pub struct Kernel {
    threads: BTreeMap<ThreadHandle, KernelThread>,
    events: BTreeMap<EventHandle, KernelEvent>,
    event_handle_owners: BTreeMap<EventHandle, ProcessId>,
    event_handle_aliases: BTreeMap<EventHandle, EventHandle>,
    processes: Vec<KernelProcess>,
    memory_pools: MemoryPoolAccountant,
    resource_limits: Vec<KernelResourceLimit>,
    sessions: Vec<KernelSessionObject>,
    ports: Vec<KernelPortObject>,
    next_session_id: u64,
    next_port_id: u64,
    next_ipc_request_id: u64,
    pending_async_ipc_responses: Vec<PendingAsyncIpcResponse>,
    temporary_memory_borrows: Vec<TemporaryMemoryBorrowRecord>,
    next_temporary_memory_borrow_id: u64,
    shared_memories: Vec<KernelSharedMemoryObject>,
    transfer_memories: Vec<KernelTransferMemoryObject>,
    arbitration_waiters: Vec<ArbitrationWaiter>,
    process_wide_key_waiters: Vec<ProcessWideKeyWaiter>,
    next_handle: u32,
    next_ready_order: u64,
    current_thread: Option<ThreadHandle>,
    current_process_id: ProcessId,
    current_processor: u8,
    clock_ns: u64,
}

impl Default for Kernel {
    fn default() -> Self {
        Self::new(0)
    }
}

impl Kernel {
    /// Creates a kernel instance attached to the specified emulated core.
    pub fn new(current_processor: u8) -> Self {
        Self {
            threads: BTreeMap::new(),
            events: BTreeMap::new(),
            event_handle_owners: BTreeMap::new(),
            event_handle_aliases: BTreeMap::new(),
            processes: vec![KernelProcess::new(
                ProcessId(1),
                DEFAULT_PROCESS_MEMORY_LIMIT,
                MemoryPoolKind::Application,
            )],
            memory_pools: MemoryPoolAccountant::four_gib_mode(),
            resource_limits: Vec::new(),
            sessions: Vec::new(),
            ports: Vec::new(),
            next_session_id: 1,
            next_port_id: 1,
            next_ipc_request_id: 1,
            pending_async_ipc_responses: Vec::new(),
            temporary_memory_borrows: Vec::new(),
            next_temporary_memory_borrow_id: 1,
            shared_memories: Vec::new(),
            transfer_memories: Vec::new(),
            arbitration_waiters: Vec::new(),
            process_wide_key_waiters: Vec::new(),
            next_handle: 1,
            next_ready_order: 1,
            current_thread: None,
            current_process_id: ProcessId(1),
            current_processor: current_processor.min(3),
            clock_ns: 0,
        }
    }

    /// Returns the process currently selected by the kernel execution context.
    pub const fn current_process_id(&self) -> ProcessId {
        self.current_process_id
    }

    /// Looks up a process resource table.
    pub fn process(&self, id: ProcessId) -> Result<&KernelProcess, KernelError> {
        self.processes
            .iter()
            .find(|process| process.id == id)
            .ok_or(KernelError::InvalidProcessId { id: id.raw() })
    }

    /// Registers a process with its own memory-object handle table and quota.
    pub fn create_process(
        &mut self,
        id: ProcessId,
        memory_limit_bytes: u64,
    ) -> Result<(), KernelError> {
        self.create_process_in_pool(id, memory_limit_bytes, MemoryPoolKind::Application)
    }

    /// Registers a process in an explicitly selected global memory pool.
    pub fn create_process_in_pool(
        &mut self,
        id: ProcessId,
        memory_limit_bytes: u64,
        memory_pool: MemoryPoolKind,
    ) -> Result<(), KernelError> {
        if id.raw() == 0 || self.processes.iter().any(|process| process.id == id) {
            return Err(KernelError::ProcessAlreadyExists { id: id.raw() });
        }
        if memory_limit_bytes == 0 || memory_limit_bytes > MAX_GUEST_ADDRESS_SPACE {
            return Err(KernelError::ProcessMemoryLimitExceeded {
                requested: memory_limit_bytes,
                limit: MAX_GUEST_ADDRESS_SPACE,
            });
        }
        self.processes
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        self.processes
            .push(KernelProcess::new(id, memory_limit_bytes, memory_pool));
        Ok(())
    }

    /// Returns the configured global memory-pool capacities.
    pub const fn memory_pool_limits(&self) -> MemoryPoolLimits {
        self.memory_pools.limits
    }

    /// Returns current global memory-pool use.
    pub const fn memory_pool_usage(&self) -> MemoryPoolUsage {
        self.memory_pools.usage
    }

    /// Returns unused capacity in the System pool for mods and system resources.
    pub const fn system_pool_available_bytes(&self) -> u64 {
        self.memory_pools
            .limit(MemoryPoolKind::System)
            .saturating_sub(self.memory_pools.used(MemoryPoolKind::System))
    }

    /// Returns a pool's currently effective capacity after active temporary reallocations.
    pub const fn effective_memory_pool_limit(&self, pool: MemoryPoolKind) -> u64 {
        self.memory_pools.limit(pool)
    }

    /// Temporarily reallocates Application capacity to Applet or System.
    ///
    /// The global borrow cap is 10 MiB. Application's effective capacity is
    /// reduced by the borrowed amount, preserving the fixed combined 4 GiB
    /// capacity. The returned token must be released after transient work ends.
    pub fn borrow_temporary_memory_from_application(
        &mut self,
        target: MemoryPoolKind,
        bytes: u64,
    ) -> Result<TemporaryMemoryBorrow, KernelError> {
        self.temporary_memory_borrows
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        let id = self.next_temporary_memory_borrow_id;
        let next_id = id.checked_add(1).ok_or(KernelError::AllocationFailed)?;
        self.memory_pools.borrow_from_application(target, bytes)?;
        self.temporary_memory_borrows
            .push(TemporaryMemoryBorrowRecord { id, target, bytes });
        self.next_temporary_memory_borrow_id = next_id;
        Ok(TemporaryMemoryBorrow { id })
    }

    /// Returns a temporary capacity borrow to Application.
    ///
    /// The operation is rejected until the destination pool's live use fits
    /// its configured non-borrowed capacity.
    pub fn release_temporary_memory_borrow(
        &mut self,
        borrow: &TemporaryMemoryBorrow,
    ) -> Result<(), KernelError> {
        let index = self
            .temporary_memory_borrows
            .iter()
            .position(|record| record.id == borrow.id)
            .ok_or(KernelError::InvalidTemporaryMemoryBorrow { id: borrow.id })?;
        let record = self.temporary_memory_borrows[index];
        self.memory_pools
            .return_to_application(record.target, record.bytes)?;
        self.temporary_memory_borrows.remove(index);
        Ok(())
    }

    /// Reconfigures pool ceilings without invalidating existing reservations.
    pub fn set_memory_pool_limits(&mut self, limits: MemoryPoolLimits) -> Result<(), KernelError> {
        self.memory_pools.set_limits(limits)
    }

    /// Creates a ResourceLimit object owned by the current process.
    ///
    /// Physical memory starts at the emulator's 4 GiB ceiling. Other categories
    /// default to a permissive signed maximum until the creator configures them
    /// through SetResourceLimitLimitValue.
    pub fn create_resource_limit(&mut self) -> Result<ResourceLimitHandle, KernelError> {
        self.resource_limits
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        let handle = ResourceLimitHandle(self.allocate_handle()?);
        self.resource_limits
            .push(KernelResourceLimit::new(handle, self.current_process_id));
        Ok(handle)
    }

    fn resource_limit_index(
        &self,
        handle: ResourceLimitHandle,
        require_open_handle: bool,
    ) -> Result<usize, KernelError> {
        let index = self
            .resource_limits
            .iter()
            .position(|entry| entry.handle == handle)
            .ok_or(KernelError::InvalidResourceLimitHandle {
                handle: handle.raw(),
            })?;
        let entry = &self.resource_limits[index];
        if require_open_handle && !entry.handle_open {
            return Err(KernelError::InvalidResourceLimitHandle {
                handle: handle.raw(),
            });
        }
        if require_open_handle && entry.owner_process != self.current_process_id {
            return Err(KernelError::ResourceLimitOwnerMismatch {
                owner_process_id: entry.owner_process.raw(),
                caller_process_id: self.current_process_id.raw(),
            });
        }
        Ok(index)
    }

    /// Sets a ResourceLimit ceiling, rejecting negative values and limits below live use.
    pub fn set_resource_limit_limit_value(
        &mut self,
        handle: ResourceLimitHandle,
        resource: LimitableResource,
        limit_value: i64,
    ) -> Result<(), KernelError> {
        let index = self.resource_limit_index(handle, true)?;
        if limit_value < 0 {
            return Err(KernelError::InvalidResourceLimitValue { value: limit_value });
        }
        let current = self.resource_limits[index].value(resource).current;
        if limit_value < current {
            return Err(KernelError::ResourceLimitBelowCurrent {
                resource,
                requested: limit_value,
                current,
            });
        }
        self.resource_limits[index].value_mut(resource).limit = limit_value;
        Ok(())
    }

    /// Returns a ResourceLimit object's configured ceiling.
    pub fn get_resource_limit_limit_value(
        &self,
        handle: ResourceLimitHandle,
        resource: LimitableResource,
    ) -> Result<i64, KernelError> {
        let index = self.resource_limit_index(handle, true)?;
        Ok(self.resource_limits[index].value(resource).limit)
    }

    /// Returns the aggregate live use of a ResourceLimit category.
    pub fn get_resource_limit_current_value(
        &self,
        handle: ResourceLimitHandle,
        resource: LimitableResource,
    ) -> Result<i64, KernelError> {
        let index = self.resource_limit_index(handle, true)?;
        Ok(self.resource_limits[index].value(resource).current)
    }

    /// Returns the largest live use recorded for a ResourceLimit category.
    pub fn get_resource_limit_peak_value(
        &self,
        handle: ResourceLimitHandle,
        resource: LimitableResource,
    ) -> Result<i64, KernelError> {
        let index = self.resource_limit_index(handle, true)?;
        Ok(self.resource_limits[index].value(resource).peak)
    }

    /// Attaches a ResourceLimit object to a process and imports its existing use.
    ///
    /// The caller must own the ResourceLimit handle. Multiple processes may
    /// share one object, and their usage is aggregated against the same ceiling.
    pub fn attach_process_resource_limit(
        &mut self,
        process_id: ProcessId,
        handle: ResourceLimitHandle,
    ) -> Result<(), KernelError> {
        let process_index = self
            .processes
            .iter()
            .position(|process| process.id == process_id)
            .ok_or(KernelError::InvalidProcessId {
                id: process_id.raw(),
            })?;
        if self.processes[process_index].resource_limit.is_some() {
            return Err(KernelError::ProcessResourceLimitAlreadyAttached {
                process_id: process_id.raw(),
            });
        }
        let limit_index = self.resource_limit_index(handle, true)?;
        let thread_count = self
            .threads
            .values()
            .filter(|thread| {
                thread.process_id == process_id && thread.state != ThreadState::Terminated
            })
            .count();
        let event_count = self
            .events
            .values()
            .filter(|event| event.owner_process_id == process_id)
            .count();
        let transfer_count = self
            .transfer_memories
            .iter()
            .filter(|transfer| transfer.owner == process_id)
            .count();
        let process = &self.processes[process_index];
        let increments = [
            (
                LimitableResource::PhysicalMemoryMax,
                i64::try_from(process.memory_usage_bytes())
                    .map_err(|_| KernelError::AllocationFailed)?,
            ),
            (
                LimitableResource::ThreadCountMax,
                i64::try_from(thread_count).map_err(|_| KernelError::AllocationFailed)?,
            ),
            (
                LimitableResource::EventCountMax,
                i64::try_from(event_count).map_err(|_| KernelError::AllocationFailed)?,
            ),
            (
                LimitableResource::TransferMemoryCountMax,
                i64::try_from(transfer_count).map_err(|_| KernelError::AllocationFailed)?,
            ),
            (
                LimitableResource::SessionCountMax,
                i64::try_from(
                    self.sessions
                        .iter()
                        .filter(|session| session.owner_process_id == process_id)
                        .count(),
                )
                .map_err(|_| KernelError::AllocationFailed)?,
            ),
        ];
        let next_attached_processes = self.resource_limits[limit_index]
            .attached_processes
            .checked_add(1)
            .ok_or(KernelError::AllocationFailed)?;
        for (resource, increment) in increments {
            let value = self.resource_limits[limit_index].value(resource);
            let requested = value
                .current
                .checked_add(increment)
                .ok_or(KernelError::AllocationFailed)?;
            if requested > value.limit {
                return Err(KernelError::ResourceLimitExceeded {
                    resource,
                    requested,
                    limit: value.limit,
                });
            }
        }
        for (resource, increment) in increments {
            let value = self.resource_limits[limit_index].value_mut(resource);
            value.current += increment;
            value.peak = value.peak.max(value.current);
        }
        self.resource_limits[limit_index].attached_processes = next_attached_processes;
        self.processes[process_index].resource_limit = Some(handle);
        Ok(())
    }

    fn adjust_process_resource_limit(
        &mut self,
        process_id: ProcessId,
        resource: LimitableResource,
        delta: i64,
    ) -> Result<(), KernelError> {
        let Some(handle) = self
            .processes
            .iter()
            .find(|process| process.id == process_id)
            .ok_or(KernelError::InvalidProcessId {
                id: process_id.raw(),
            })?
            .resource_limit
        else {
            return Ok(());
        };
        let index = self
            .resource_limits
            .iter()
            .position(|entry| entry.handle == handle)
            .ok_or(KernelError::InvalidResourceLimitHandle {
                handle: handle.raw(),
            })?;
        let value = self.resource_limits[index].value_mut(resource);
        let requested = value
            .current
            .checked_add(delta)
            .ok_or(KernelError::AllocationFailed)?;
        if requested < 0 {
            return Err(KernelError::AllocationFailed);
        }
        if requested > value.limit {
            return Err(KernelError::ResourceLimitExceeded {
                resource,
                requested,
                limit: value.limit,
            });
        }
        value.current = requested;
        value.peak = value.peak.max(requested);
        Ok(())
    }

    /// Detaches a process from its ResourceLimit and releases its aggregate counters.
    ///
    /// This is called during process destruction after live resources have been
    /// released. A closed ResourceLimit object is reclaimed when its last
    /// attached process detaches.
    fn detach_process_resource_limit(&mut self, process_id: ProcessId) -> Result<(), KernelError> {
        let process_index = self
            .processes
            .iter()
            .position(|process| process.id == process_id)
            .ok_or(KernelError::InvalidProcessId {
                id: process_id.raw(),
            })?;
        let Some(handle) = self.processes[process_index].resource_limit else {
            return Ok(());
        };
        let limit_index = self
            .resource_limits
            .iter()
            .position(|entry| entry.handle == handle)
            .ok_or(KernelError::InvalidResourceLimitHandle {
                handle: handle.raw(),
            })?;
        let process = &self.processes[process_index];
        let thread_count = self
            .threads
            .values()
            .filter(|thread| {
                thread.process_id == process_id && thread.state != ThreadState::Terminated
            })
            .count();
        let event_count = self
            .events
            .values()
            .filter(|event| event.owner_process_id == process_id)
            .count();
        let transfer_count = self
            .transfer_memories
            .iter()
            .filter(|transfer| transfer.owner == process_id)
            .count();
        let decrements = [
            (
                LimitableResource::PhysicalMemoryMax,
                i64::try_from(process.memory_usage_bytes())
                    .map_err(|_| KernelError::AllocationFailed)?,
            ),
            (
                LimitableResource::ThreadCountMax,
                i64::try_from(thread_count).map_err(|_| KernelError::AllocationFailed)?,
            ),
            (
                LimitableResource::EventCountMax,
                i64::try_from(event_count).map_err(|_| KernelError::AllocationFailed)?,
            ),
            (
                LimitableResource::TransferMemoryCountMax,
                i64::try_from(transfer_count).map_err(|_| KernelError::AllocationFailed)?,
            ),
            (
                LimitableResource::SessionCountMax,
                i64::try_from(
                    self.sessions
                        .iter()
                        .filter(|session| session.owner_process_id == process_id)
                        .count(),
                )
                .map_err(|_| KernelError::AllocationFailed)?,
            ),
        ];
        let next_attached_processes = self.resource_limits[limit_index]
            .attached_processes
            .checked_sub(1)
            .ok_or(KernelError::AllocationFailed)?;
        let mut next_values = [0_i64; 5];
        for (resource, decrement) in decrements {
            let current = self.resource_limits[limit_index].value(resource).current;
            next_values[resource as usize] = current
                .checked_sub(decrement)
                .filter(|value| *value >= 0)
                .ok_or(KernelError::AllocationFailed)?;
        }
        for (resource, _) in decrements {
            let value = self.resource_limits[limit_index].value_mut(resource);
            value.current = next_values[resource as usize];
        }
        self.resource_limits[limit_index].attached_processes = next_attached_processes;
        self.processes[process_index].resource_limit = None;
        if next_attached_processes == 0 && !self.resource_limits[limit_index].handle_open {
            self.resource_limits.remove(limit_index);
        }
        Ok(())
    }

    /// Closes a ResourceLimit handle. The object remains alive while processes reference it.
    fn close_resource_limit_handle(
        &mut self,
        handle: ResourceLimitHandle,
    ) -> Result<(), KernelError> {
        let index = self.resource_limit_index(handle, true)?;
        self.resource_limits[index].handle_open = false;
        if self.resource_limits[index].attached_processes == 0 {
            self.resource_limits.remove(index);
        }
        Ok(())
    }

    /// Changes a process's category ceilings if every current use still fits.
    pub fn set_process_resource_limits(
        &mut self,
        id: ProcessId,
        limits: ProcessResourceLimits,
    ) -> Result<(), KernelError> {
        let process = self
            .processes
            .iter_mut()
            .find(|process| process.id == id)
            .ok_or(KernelError::InvalidProcessId { id: id.raw() })?;
        for class in [
            ProcessMemoryClass::StaticCode,
            ProcessMemoryClass::Stack,
            ProcessMemoryClass::Tls,
            ProcessMemoryClass::Ipc,
            ProcessMemoryClass::Gpu,
        ] {
            let used = process.resource_usage(class);
            let limit = match class {
                ProcessMemoryClass::StaticCode => limits.static_code_bytes,
                ProcessMemoryClass::Stack => limits.stack_bytes,
                ProcessMemoryClass::Tls => limits.tls_bytes,
                ProcessMemoryClass::Ipc => limits.ipc_bytes,
                ProcessMemoryClass::Gpu => limits.gpu_bytes,
            };
            if used > limit {
                return Err(KernelError::ProcessResourceLimitExceeded {
                    process_id: id.raw(),
                    class,
                    requested: used,
                    limit,
                });
            }
        }
        process.resource_limits = limits;
        Ok(())
    }

    /// Creates a process and atomically charges its NPDM-derived initial resources.
    pub fn create_process_with_layout(
        &mut self,
        id: ProcessId,
        memory_limit_bytes: u64,
        memory_pool: MemoryPoolKind,
        layout: &switch1_loader::ProcessAddressSpaceLayout,
    ) -> Result<(), KernelError> {
        if layout.process_id() != id.raw()
            || layout.guest_size() == 0
            || layout.guest_size() > MAX_GUEST_ADDRESS_SPACE
            || layout.guest_memory_layout().process_id != Some(id.raw())
        {
            return Err(KernelError::AddressSpaceProcessMismatch {
                expected: id.raw(),
                actual: layout.process_id(),
            });
        }
        self.create_process_in_pool(id, memory_limit_bytes, memory_pool)?;

        let charges = layout.memory_charges();
        let resource_charges = [
            (ProcessMemoryClass::StaticCode, charges.static_code_bytes),
            (ProcessMemoryClass::Stack, charges.stack_bytes),
            (ProcessMemoryClass::Tls, charges.tls_bytes),
            (ProcessMemoryClass::Ipc, charges.ipc_bytes),
            (ProcessMemoryClass::Gpu, charges.gpu_bytes),
        ];
        let mut reserved_count = 0_usize;
        for (class, bytes) in resource_charges {
            if let Err(error) = self.reserve_process_memory(id, class, bytes) {
                for (reserved_class, reserved_bytes) in
                    resource_charges[..reserved_count].iter().rev().copied()
                {
                    if reserved_bytes != 0
                        && self
                            .release_process_memory(id, reserved_class, reserved_bytes)
                            .is_err()
                    {
                        return Err(KernelError::AllocationFailed);
                    }
                }
                self.processes.retain(|process| process.id != id);
                return Err(error);
            }
            reserved_count += 1;
        }

        if let Err(error) = self.reserve_process_system_resources(id, charges.system_resource_bytes)
        {
            for (reserved_class, reserved_bytes) in
                resource_charges[..reserved_count].iter().rev().copied()
            {
                if reserved_bytes != 0
                    && self
                        .release_process_memory(id, reserved_class, reserved_bytes)
                        .is_err()
                {
                    return Err(KernelError::AllocationFailed);
                }
            }
            self.processes.retain(|process| process.id != id);
            return Err(error);
        }
        Ok(())
    }

    /// Reserves process memory in a category and the process's assigned global pool.
    pub fn reserve_process_memory(
        &mut self,
        id: ProcessId,
        class: ProcessMemoryClass,
        bytes: u64,
    ) -> Result<(), KernelError> {
        let index = self
            .processes
            .iter()
            .position(|process| process.id == id)
            .ok_or(KernelError::InvalidProcessId { id: id.raw() })?;
        let process = &self.processes[index];
        let current_class = process.resource_usage(class);
        let requested_class =
            current_class
                .checked_add(bytes)
                .ok_or(KernelError::ProcessResourceLimitExceeded {
                    process_id: id.raw(),
                    class,
                    requested: u64::MAX,
                    limit: process.resource_limit(class),
                })?;
        if requested_class > process.resource_limit(class) {
            return Err(KernelError::ProcessResourceLimitExceeded {
                process_id: id.raw(),
                class,
                requested: requested_class,
                limit: process.resource_limit(class),
            });
        }
        let requested_total = process.memory_usage_bytes().checked_add(bytes).ok_or(
            KernelError::ProcessMemoryLimitExceeded {
                requested: u64::MAX,
                limit: process.memory_limit_bytes,
            },
        )?;
        if requested_total > process.memory_limit_bytes {
            return Err(KernelError::ProcessMemoryLimitExceeded {
                requested: requested_total,
                limit: process.memory_limit_bytes,
            });
        }
        let pool = process.memory_pool;
        self.memory_pools.reserve(pool, bytes)?;
        if let Err(error) = self.adjust_process_resource_limit(
            id,
            LimitableResource::PhysicalMemoryMax,
            i64::try_from(bytes).map_err(|_| KernelError::AllocationFailed)?,
        ) {
            self.memory_pools.release(pool, bytes)?;
            return Err(error);
        }
        self.processes[index].set_resource_usage(class, requested_class);
        Ok(())
    }

    /// Releases a process memory category and its matching global-pool reservation.
    pub fn release_process_memory(
        &mut self,
        id: ProcessId,
        class: ProcessMemoryClass,
        bytes: u64,
    ) -> Result<(), KernelError> {
        let index = self
            .processes
            .iter()
            .position(|process| process.id == id)
            .ok_or(KernelError::InvalidProcessId { id: id.raw() })?;
        let process = &self.processes[index];
        let remaining = process
            .resource_usage(class)
            .checked_sub(bytes)
            .ok_or(KernelError::AllocationFailed)?;
        let pool = process.memory_pool;
        self.memory_pools.release(pool, bytes)?;
        self.adjust_process_resource_limit(
            id,
            LimitableResource::PhysicalMemoryMax,
            -i64::try_from(bytes).map_err(|_| KernelError::AllocationFailed)?,
        )?;
        self.processes[index].set_resource_usage(class, remaining);
        Ok(())
    }

    /// Charges NPDM system-resource memory against both the process limit and System pool.
    pub fn reserve_process_system_resources(
        &mut self,
        id: ProcessId,
        bytes: u64,
    ) -> Result<(), KernelError> {
        let index = self
            .processes
            .iter()
            .position(|process| process.id == id)
            .ok_or(KernelError::InvalidProcessId { id: id.raw() })?;
        let process = &self.processes[index];
        let requested = process.system_resource_bytes.checked_add(bytes).ok_or(
            KernelError::ProcessMemoryLimitExceeded {
                requested: u64::MAX,
                limit: process.memory_limit_bytes,
            },
        )?;
        let total = process.memory_usage_bytes().checked_add(bytes).ok_or(
            KernelError::ProcessMemoryLimitExceeded {
                requested: u64::MAX,
                limit: process.memory_limit_bytes,
            },
        )?;
        if total > process.memory_limit_bytes {
            return Err(KernelError::ProcessMemoryLimitExceeded {
                requested: total,
                limit: process.memory_limit_bytes,
            });
        }
        self.memory_pools.reserve(MemoryPoolKind::System, bytes)?;
        if let Err(error) = self.adjust_process_resource_limit(
            id,
            LimitableResource::PhysicalMemoryMax,
            i64::try_from(bytes).map_err(|_| KernelError::AllocationFailed)?,
        ) {
            self.memory_pools.release(MemoryPoolKind::System, bytes)?;
            return Err(error);
        }
        self.processes[index].system_resource_bytes = requested;
        Ok(())
    }

    /// Releases the process's NPDM system-resource reservation.
    pub fn release_process_system_resources(
        &mut self,
        id: ProcessId,
        bytes: u64,
    ) -> Result<(), KernelError> {
        let index = self
            .processes
            .iter()
            .position(|process| process.id == id)
            .ok_or(KernelError::InvalidProcessId { id: id.raw() })?;
        let remaining = self.processes[index]
            .system_resource_bytes
            .checked_sub(bytes)
            .ok_or(KernelError::AllocationFailed)?;
        self.memory_pools.release(MemoryPoolKind::System, bytes)?;
        self.adjust_process_resource_limit(
            id,
            LimitableResource::PhysicalMemoryMax,
            -i64::try_from(bytes).map_err(|_| KernelError::AllocationFailed)?,
        )?;
        self.processes[index].system_resource_bytes = remaining;
        Ok(())
    }

    /// Destroys a process only after its handles, mappings, heap and threads are gone.
    pub fn destroy_process(&mut self, id: ProcessId) -> Result<(), KernelError> {
        if id == self.current_process_id {
            return Err(KernelError::ProcessBusy { id: id.raw() });
        }
        let index = self
            .processes
            .iter()
            .position(|process| process.id == id)
            .ok_or(KernelError::InvalidProcessId { id: id.raw() })?;
        let process = &self.processes[index];
        let has_live_thread = self
            .threads
            .values()
            .any(|thread| thread.process_id == id && thread.state != ThreadState::Terminated);
        let has_owned_event = self
            .events
            .values()
            .any(|event| event.owner_process_id == id)
            || self.event_handle_owners.values().any(|owner| *owner == id);
        let has_owned_transfer_memory = self
            .transfer_memories
            .iter()
            .any(|transfer| transfer.owner == id);
        let has_owned_session = self.sessions.iter().any(|session| {
            session.owner_process_id == id
                || (session.server_process_id == id && session.server_open)
                || (session.client_process_id == id && session.client_open)
        });
        let has_open_port = self
            .ports
            .iter()
            .any(|port| port.owner_process_id == id && (port.server_open || port.client_open));
        let has_open_resource_limit = self
            .resource_limits
            .iter()
            .any(|limit| limit.owner_process == id && limit.handle_open);
        if !process.handles.is_empty()
            || !process.mappings.is_empty()
            || process.memory_usage_bytes() != 0
            || has_live_thread
            || has_owned_event
            || has_owned_transfer_memory
            || has_owned_session
            || has_open_port
            || has_open_resource_limit
        {
            return Err(KernelError::ProcessBusy { id: id.raw() });
        }
        self.detach_process_resource_limit(id)?;
        self.threads.retain(|_, thread| thread.process_id != id);
        self.processes.remove(index);
        Ok(())
    }

    /// Selects the process context used by subsequent direct SVC dispatches.
    pub fn set_current_process(&mut self, id: ProcessId) -> Result<(), KernelError> {
        self.process(id)?;
        self.current_process_id = id;
        Ok(())
    }

    /// Creates another process-local handle to a memory object.
    ///
    /// This is the kernel-side primitive used by IPC handle transfer. The new
    /// handle is distinct from the sender's handle and is stored only in the
    /// receiver's handle table.
    pub fn duplicate_memory_handle(
        &mut self,
        source_process: ProcessId,
        destination_process: ProcessId,
        source_handle: MemoryHandle,
    ) -> Result<MemoryHandle, KernelError> {
        let source_index = self
            .processes
            .iter()
            .position(|process| process.id == source_process)
            .ok_or(KernelError::InvalidProcessId {
                id: source_process.raw(),
            })?;
        let destination_index = self
            .processes
            .iter()
            .position(|process| process.id == destination_process)
            .ok_or(KernelError::InvalidProcessId {
                id: destination_process.raw(),
            })?;
        let entry = self.processes[source_index]
            .handles
            .iter()
            .find(|entry| entry.handle == source_handle)
            .copied()
            .ok_or(KernelError::InvalidMemoryHandle {
                handle: source_handle.raw(),
            })?;
        if !entry.rights.contains(MemoryHandleRights::DUPLICATE) {
            return Err(KernelError::MemoryHandleRightsViolation {
                handle: source_handle.raw(),
            });
        }
        self.processes[destination_index]
            .handles
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        let handle = MemoryHandle(self.allocate_handle()?);
        match entry.object {
            ProcessMemoryObject::Shared(id) => {
                let object = self
                    .shared_memories
                    .iter_mut()
                    .find(|object| object.id == id)
                    .ok_or(KernelError::InvalidMemoryHandle {
                        handle: source_handle.raw(),
                    })?;
                object.handle_count = object
                    .handle_count
                    .checked_add(1)
                    .ok_or(KernelError::HandleSpaceExhausted)?;
            }
            ProcessMemoryObject::Transfer(id) => {
                let object = self
                    .transfer_memories
                    .iter_mut()
                    .find(|object| object.id == id)
                    .ok_or(KernelError::InvalidMemoryHandle {
                        handle: source_handle.raw(),
                    })?;
                object.handle_count = object
                    .handle_count
                    .checked_add(1)
                    .ok_or(KernelError::HandleSpaceExhausted)?;
            }
        }
        self.processes[destination_index]
            .handles
            .push(ProcessMemoryHandle {
                handle,
                object: entry.object,
                rights: entry.rights,
            });
        Ok(handle)
    }

    fn reserve_process_mapping_record(&mut self, process_id: ProcessId) -> Result<(), KernelError> {
        let process = self
            .processes
            .iter_mut()
            .find(|process| process.id == process_id)
            .ok_or(KernelError::InvalidProcessId {
                id: process_id.raw(),
            })?;
        process
            .mappings
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)
    }

    fn record_process_mapping(
        &mut self,
        process_id: ProcessId,
        object: ProcessMemoryObject,
        address: u64,
        size: u64,
    ) -> Result<(), KernelError> {
        let process = self
            .processes
            .iter_mut()
            .find(|process| process.id == process_id)
            .ok_or(KernelError::InvalidProcessId {
                id: process_id.raw(),
            })?;
        process.mappings.push(ProcessMemoryMapping {
            object,
            address,
            size,
        });
        Ok(())
    }

    fn remove_process_mapping(
        &mut self,
        process_id: ProcessId,
        object: ProcessMemoryObject,
        address: u64,
        size: u64,
    ) -> Result<(), KernelError> {
        let process = self
            .processes
            .iter_mut()
            .find(|process| process.id == process_id)
            .ok_or(KernelError::InvalidProcessId {
                id: process_id.raw(),
            })?;
        let index = process
            .mappings
            .iter()
            .position(|mapping| {
                mapping.object == object && mapping.address == address && mapping.size == size
            })
            .ok_or(KernelError::MemoryObjectBusy { handle: 0 })?;
        process.mappings.remove(index);
        Ok(())
    }

    fn process_has_object_mapping(
        &self,
        process_id: ProcessId,
        object: ProcessMemoryObject,
    ) -> bool {
        self.processes
            .iter()
            .find(|process| process.id == process_id)
            .is_some_and(|process| {
                process
                    .mappings
                    .iter()
                    .any(|mapping| mapping.object == object)
            })
    }

    fn validate_memory_owner(
        process_id: ProcessId,
        memory: &GuestMemory,
    ) -> Result<(), KernelError> {
        if let Some(actual) = memory.layout().process_id
            && actual != process_id.raw()
        {
            return Err(KernelError::AddressSpaceProcessMismatch {
                expected: process_id.raw(),
                actual,
            });
        }
        Ok(())
    }

    fn process_handle_entry(
        &self,
        process_id: ProcessId,
        handle: MemoryHandle,
        required: MemoryHandleRights,
    ) -> Result<ProcessMemoryObject, KernelError> {
        let process = self.process(process_id)?;
        let entry = process
            .handles
            .iter()
            .find(|entry| entry.handle == handle)
            .ok_or(KernelError::InvalidMemoryHandle {
                handle: handle.raw(),
            })?;
        if !entry.rights.contains(required) {
            return Err(KernelError::MemoryHandleRightsViolation {
                handle: handle.raw(),
            });
        }
        Ok(entry.object)
    }

    /// Creates a thread in the Created state.
    pub fn create_thread(&mut self, info: ThreadCreateInfo) -> Result<ThreadHandle, KernelError> {
        if info.entry_pc & 3 != 0 {
            return Err(KernelError::MisalignedEntry {
                entry_pc: info.entry_pc,
            });
        }
        if info.stack_top == 0 || info.stack_top & 0xF != 0 {
            return Err(KernelError::InvalidStackTop {
                stack_top: info.stack_top,
            });
        }
        let priority = u8::try_from(info.priority).map_err(|_| KernelError::InvalidPriority {
            priority: info.priority,
        })?;
        if priority > MAX_THREAD_PRIORITY {
            return Err(KernelError::InvalidPriority {
                priority: info.priority,
            });
        }

        let affinity_mask = match info.processor_id {
            -2 => VALID_CORE_AFFINITY_MASK,
            0..=3 => 1_u64 << info.processor_id,
            _ => {
                return Err(KernelError::InvalidProcessorId {
                    processor_id: info.processor_id,
                });
            }
        };

        let raw = self.allocate_handle()?;
        self.adjust_process_resource_limit(
            self.current_process_id,
            LimitableResource::ThreadCountMax,
            1,
        )?;
        let handle = ThreadHandle(raw);
        self.threads.insert(
            handle,
            KernelThread {
                handle,
                process_id: self.current_process_id,
                entry_pc: info.entry_pc,
                argument: info.argument,
                stack_top: info.stack_top,
                priority,
                affinity_mask,
                state: ThreadState::Created,
                ready_order: 0,
                wake_deadline_ns: None,
                pending_wait: None,
                pending_svc_result: None,
                thread_local_region: None,
                pending_ipc_wait: None,
                pending_ipc_incoming: None,
                pending_ipc_response: None,
                cancel_sync_pending: false,
            },
        );
        Ok(handle)
    }

    /// Starts a previously created thread and makes it runnable.
    pub fn start_thread(&mut self, handle: ThreadHandle) -> Result<(), KernelError> {
        let state = self.thread(handle)?.state;
        if state != ThreadState::Created {
            return Err(KernelError::InvalidThreadState {
                handle: handle.raw(),
                state,
            });
        }
        let order = self.allocate_ready_order()?;
        let thread = self
            .threads
            .get_mut(&handle)
            .ok_or(KernelError::InvalidThreadHandle {
                handle: handle.raw(),
            })?;
        thread.state = ThreadState::Runnable;
        thread.ready_order = order;
        Ok(())
    }

    /// Returns a thread by handle.
    pub fn thread(&self, handle: ThreadHandle) -> Result<&KernelThread, KernelError> {
        self.threads
            .get(&handle)
            .ok_or(KernelError::InvalidThreadHandle {
                handle: handle.raw(),
            })
    }

    /// Returns the current thread handle, if one is executing.
    pub const fn current_thread(&self) -> Option<ThreadHandle> {
        self.current_thread
    }
    /// Returns whether the process has exited.
    pub fn process_exited(&self) -> bool {
        self.processes
            .iter()
            .find(|process| process.id == self.current_process_id)
            .is_none_or(|process| process.exited)
    }
    /// Returns the emulated monotonic kernel clock in nanoseconds.
    pub const fn clock_ns(&self) -> u64 {
        self.clock_ns
    }

    /// Selects the highest-priority runnable thread compatible with this core.
    /// Equal-priority threads are selected in FIFO order.
    pub fn schedule_next(&mut self) -> Result<Option<ThreadHandle>, KernelError> {
        if let Some(current) = self.current_thread.take() {
            let order = self.allocate_ready_order()?;
            if let Some(thread) = self.threads.get_mut(&current)
                && thread.state == ThreadState::Running
            {
                thread.state = ThreadState::Runnable;
                thread.ready_order = order;
            }
        }
        let selected = self
            .threads
            .values()
            .filter(|thread| {
                thread.state == ThreadState::Runnable
                    && thread.affinity_mask & (1_u64 << self.current_processor) != 0
            })
            .min_by_key(|thread| (thread.priority, thread.ready_order, thread.handle))
            .map(KernelThread::handle);

        if let Some(handle) = selected {
            let process_id = self
                .threads
                .get(&handle)
                .map(KernelThread::process_id)
                .ok_or(KernelError::InvalidThreadHandle {
                    handle: handle.raw(),
                })?;
            let thread = self
                .threads
                .get_mut(&handle)
                .ok_or(KernelError::InvalidThreadHandle {
                    handle: handle.raw(),
                })?;
            thread.state = ThreadState::Running;
            self.current_thread = Some(handle);
            self.current_process_id = process_id;
        }
        Ok(selected)
    }

    /// Yields the current thread and selects the next runnable thread.
    pub fn yield_current(&mut self) -> Result<Option<ThreadHandle>, KernelError> {
        self.schedule_next()
    }

    /// Blocks the current thread on a synchronization reason and schedules another.
    pub fn block_current(
        &mut self,
        reason: WaitReason,
    ) -> Result<Option<ThreadHandle>, KernelError> {
        let handle = self
            .current_thread
            .take()
            .ok_or(KernelError::NoCurrentThread)?;
        let thread = self
            .threads
            .get_mut(&handle)
            .ok_or(KernelError::InvalidThreadHandle {
                handle: handle.raw(),
            })?;
        thread.state = ThreadState::Waiting(reason);
        thread.wake_deadline_ns = None;
        self.schedule_next()
    }

    /// Wakes a blocked thread and makes it runnable.
    pub fn wake_thread(&mut self, handle: ThreadHandle) -> Result<(), KernelError> {
        let state = self.thread(handle)?.state;
        if !matches!(state, ThreadState::Waiting(_)) {
            return Err(KernelError::InvalidThreadState {
                handle: handle.raw(),
                state,
            });
        }
        let order = self.allocate_ready_order()?;
        let thread = self
            .threads
            .get_mut(&handle)
            .ok_or(KernelError::InvalidThreadHandle {
                handle: handle.raw(),
            })?;
        thread.state = ThreadState::Runnable;
        thread.ready_order = order;
        thread.wake_deadline_ns = None;
        Ok(())
    }

    /// Advances the monotonic clock and wakes all expired sleepers.
    pub fn advance_time(&mut self, new_time_ns: u64) -> Result<Vec<ThreadHandle>, KernelError> {
        if new_time_ns < self.clock_ns {
            return Err(KernelError::ClockMovedBackwards {
                current_ns: self.clock_ns,
                requested_ns: new_time_ns,
            });
        }
        self.clock_ns = new_time_ns;
        let expired: Vec<ThreadHandle> = self
            .threads
            .values()
            .filter(|thread| {
                matches!(
                    thread.state,
                    ThreadState::Waiting(
                        WaitReason::Sleep | WaitReason::Synchronization | WaitReason::Ipc
                    )
                ) && thread
                    .wake_deadline_ns
                    .is_some_and(|deadline| deadline <= new_time_ns)
            })
            .map(KernelThread::handle)
            .collect();
        for handle in &expired {
            let timed_out_state = self.threads.get(handle).map(|thread| thread.state);
            if timed_out_state == Some(ThreadState::Waiting(WaitReason::Synchronization)) {
                self.remove_thread_from_event_waiters(*handle);
                if let Some(thread) = self.threads.get_mut(handle) {
                    thread.pending_wait = None;
                    thread.pending_svc_result = Some((RESULT_TIMEOUT, 0));
                }
            } else if timed_out_state == Some(ThreadState::Waiting(WaitReason::Ipc)) {
                self.interrupt_ipc_wait(*handle, RESULT_TIMEOUT)?;
            } else {
                self.wake_thread(*handle)?;
            }
        }
        Ok(expired)
    }

    /// Advances time and resolves process-wide-key timeouts by reacquiring their mutex.
    ///
    /// Use this entry point when the scheduler may have threads blocked in
    /// WaitProcessWideKeyAtomic; the guest memory is needed to perform the
    /// mutex hand-off before the waiter is made runnable.
    pub fn advance_time_with_memory(
        &mut self,
        new_time_ns: u64,
        memory: &mut GuestMemory,
    ) -> Result<Vec<ThreadHandle>, KernelError> {
        let mut expired = self.advance_time(new_time_ns)?;
        let timed_out: Vec<ThreadHandle> = self
            .process_wide_key_waiters
            .iter()
            .filter(|waiter| {
                self.threads.get(&waiter.thread).is_some_and(|thread| {
                    thread
                        .wake_deadline_ns
                        .is_some_and(|deadline| deadline <= new_time_ns)
                })
            })
            .map(|waiter| waiter.thread)
            .collect();

        for handle in timed_out {
            let Some(index) = self
                .process_wide_key_waiters
                .iter()
                .position(|waiter| waiter.thread == handle)
            else {
                continue;
            };
            let waiter = self.process_wide_key_waiters.remove(index);
            self.queue_mutex_reacquire(
                waiter.thread,
                waiter.mutex_address,
                waiter.tag,
                RESULT_TIMEOUT,
                memory,
            )?;
            expired.push(handle);
        }
        Ok(expired)
    }

    /// Exits the current thread and removes it from scheduling.
    pub fn exit_current_thread(&mut self) -> Result<(), KernelError> {
        let handle = self
            .current_thread
            .take()
            .ok_or(KernelError::NoCurrentThread)?;
        let process_id = self
            .threads
            .get(&handle)
            .map(|thread| thread.process_id)
            .ok_or(KernelError::InvalidThreadHandle {
                handle: handle.raw(),
            })?;
        self.adjust_process_resource_limit(process_id, LimitableResource::ThreadCountMax, -1)?;
        let thread = self
            .threads
            .get_mut(&handle)
            .ok_or(KernelError::InvalidThreadHandle {
                handle: handle.raw(),
            })?;
        thread.state = ThreadState::Terminated;
        thread.wake_deadline_ns = None;
        self.arbitration_waiters
            .retain(|waiter| waiter.thread != handle);
        self.process_wide_key_waiters
            .retain(|waiter| waiter.thread != handle);
        self.wake_waiters_for_terminated_thread(handle)?;
        Ok(())
    }

    /// Gets the priority for a thread handle.
    pub fn get_thread_priority(&self, handle: ThreadHandle) -> Result<u8, KernelError> {
        Ok(self.thread(handle)?.priority)
    }

    /// Returns the preferred processor ID and affinity mask for a thread.
    pub fn get_thread_core_mask(&self, handle: ThreadHandle) -> Result<(i32, u64), KernelError> {
        let thread = self.thread(handle)?;
        let preferred_core = if thread.affinity_mask.count_ones() == 1 {
            thread.affinity_mask.trailing_zeros() as i32
        } else {
            -2
        };
        Ok((preferred_core, thread.affinity_mask))
    }

    /// Sets a thread's preferred processor and affinity mask.
    pub fn set_thread_core_mask(
        &mut self,
        handle: ThreadHandle,
        preferred_core: i32,
        affinity_mask: u64,
    ) -> Result<(), KernelError> {
        if !matches!(preferred_core, -2 | 0..=3) {
            return Err(KernelError::InvalidProcessorId {
                processor_id: preferred_core,
            });
        }
        if affinity_mask == 0 || affinity_mask & !VALID_CORE_AFFINITY_MASK != 0 {
            return Err(KernelError::InvalidAffinityMask {
                mask: affinity_mask,
            });
        }
        if preferred_core >= 0 && affinity_mask & (1_u64 << preferred_core) == 0 {
            return Err(KernelError::InvalidAffinityMask {
                mask: affinity_mask,
            });
        }
        self.set_thread_affinity(handle, affinity_mask)
    }

    /// Sets priority while preserving lifecycle state.
    pub fn set_thread_priority(
        &mut self,
        handle: ThreadHandle,
        priority: i32,
    ) -> Result<(), KernelError> {
        let priority =
            u8::try_from(priority).map_err(|_| KernelError::InvalidPriority { priority })?;
        if priority > MAX_THREAD_PRIORITY {
            return Err(KernelError::InvalidPriority {
                priority: i32::from(priority),
            });
        }
        let thread = self
            .threads
            .get_mut(&handle)
            .ok_or(KernelError::InvalidThreadHandle {
                handle: handle.raw(),
            })?;
        thread.priority = priority;
        Ok(())
    }

    /// Changes affinity for a thread.
    pub fn set_thread_affinity(
        &mut self,
        handle: ThreadHandle,
        mask: u64,
    ) -> Result<(), KernelError> {
        if mask == 0 || mask & !VALID_CORE_AFFINITY_MASK != 0 {
            return Err(KernelError::InvalidAffinityMask { mask });
        }
        let thread = self
            .threads
            .get_mut(&handle)
            .ok_or(KernelError::InvalidThreadHandle {
                handle: handle.raw(),
            })?;
        thread.affinity_mask = mask;
        Ok(())
    }

    /// Creates a paired server/client session owned by the current process.
    ///
    /// This establishes endpoint handles and ResourceLimit lifetime only. It does
    /// not implement HIPC/CMIF message transport, request queues, or IPC buffers.
    fn read_guest_c_string(
        memory: &GuestMemory,
        address: u64,
        max_length: usize,
    ) -> Result<String, KernelError> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(max_length)
            .map_err(|_| KernelError::AllocationFailed)?;
        for offset in 0..max_length {
            let current = address
                .checked_add(offset as u64)
                .ok_or(KernelError::AllocationFailed)?;
            let byte = memory.read_u8(current)?;
            if byte == 0 {
                return String::from_utf8(bytes).map_err(|_| KernelError::InvalidPortName);
            }
            if !byte.is_ascii() {
                return Err(KernelError::InvalidPortName);
            }
            bytes.push(byte);
        }
        Err(KernelError::InvalidPortName)
    }

    fn create_session(&mut self, is_light: bool, name: u64) -> Result<(u32, u32), KernelError> {
        self.sessions
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        let id = self.next_session_id;
        let next_id = id.checked_add(1).ok_or(KernelError::AllocationFailed)?;
        let server_handle = self.allocate_handle()?;
        let client_handle = self.allocate_handle()?;
        let owner_process_id = self.current_process_id;
        self.adjust_process_resource_limit(
            owner_process_id,
            LimitableResource::SessionCountMax,
            1,
        )?;
        self.sessions.push(KernelSessionObject {
            id,
            owner_process_id,
            server_process_id: owner_process_id,
            client_process_id: owner_process_id,
            server_handle,
            client_handle,
            server_open: true,
            client_open: true,
            is_light,
            name,
            port_id: None,
            domain_enabled: false,
            domain_objects: Vec::new(),
            next_domain_object_id: 1,
            pending_requests: VecDeque::new(),
            active_request: None,
        });
        self.next_session_id = next_id;
        Ok((server_handle, client_handle))
    }

    /// Creates a server/client port pair for local or named connections.
    pub fn create_port(
        &mut self,
        max_sessions: usize,
        is_light: bool,
        name: Option<&str>,
    ) -> Result<(u32, u32), KernelError> {
        self.create_port_object(max_sessions, is_light, name.map(str::to_owned), true)
    }

    /// Registers a named server port and returns its server handle.
    pub fn manage_named_port(
        &mut self,
        name: &str,
        max_sessions: usize,
    ) -> Result<u32, KernelError> {
        let (server, _) =
            self.create_port_object(max_sessions, false, Some(name.to_owned()), false)?;
        Ok(server)
    }

    fn create_port_object(
        &mut self,
        max_sessions: usize,
        is_light: bool,
        name: Option<String>,
        create_client_handle: bool,
    ) -> Result<(u32, u32), KernelError> {
        if max_sessions == 0 || max_sessions > 0x40 {
            return Err(KernelError::InvalidWaitCount {
                count: max_sessions as i32,
            });
        }
        if let Some(name) = name.as_deref() {
            if name.is_empty() || name.len() > 0x80 || name.as_bytes().contains(&0) {
                return Err(KernelError::InvalidPortName);
            }
            if self
                .ports
                .iter()
                .any(|port| port.name.as_deref() == Some(name))
            {
                return Err(KernelError::PortNameAlreadyRegistered);
            }
        }
        self.ports
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        let id = self.next_port_id;
        let next_id = id.checked_add(1).ok_or(KernelError::AllocationFailed)?;
        let server_handle = self.allocate_handle()?;
        let client_handle = if create_client_handle {
            Some(self.allocate_handle()?)
        } else {
            None
        };
        self.ports.push(KernelPortObject {
            id,
            owner_process_id: self.current_process_id,
            server_handle,
            client_handle,
            server_open: true,
            client_open: create_client_handle,
            name,
            allowed_clients: None,
            max_sessions,
            is_light,
            pending_sessions: VecDeque::new(),
            sessions: Vec::new(),
        });
        self.next_port_id = next_id;
        Ok((server_handle, client_handle.unwrap_or(0)))
    }

    /// Restricts a named server port to a process allow-list.
    ///
    /// Some(empty) denies every client. None clears the policy and restores
    /// public named-port access. Only the server endpoint owner may change it.
    pub fn set_named_port_access_list(
        &mut self,
        server_handle: u32,
        allowed_clients: Option<&[ProcessId]>,
    ) -> Result<(), KernelError> {
        let index = self
            .ports
            .iter()
            .position(|port| {
                port.owner_process_id == self.current_process_id
                    && port.server_open
                    && port.server_handle == server_handle
                    && port.name.is_some()
            })
            .ok_or(KernelError::InvalidPortHandle {
                handle: server_handle,
            })?;
        let mut copied = Vec::new();
        if let Some(allowed) = allowed_clients {
            copied
                .try_reserve_exact(allowed.len())
                .map_err(|_| KernelError::AllocationFailed)?;
            for process_id in allowed.iter().copied() {
                self.process(process_id)?;
                if copied.contains(&process_id) {
                    continue;
                }
                copied.push(process_id);
            }
        }
        self.ports[index].allowed_clients = allowed_clients.map(|_| copied);
        Ok(())
    }

    /// Creates a client session by connecting through a registered named port.
    pub fn connect_to_named_port(&mut self, name: &str) -> Result<u32, KernelError> {
        let index = self
            .ports
            .iter()
            .position(|port| port.server_open && port.name.as_deref() == Some(name))
            .ok_or(KernelError::InvalidPortName)?;
        if self.ports[index]
            .allowed_clients
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(&self.current_process_id))
        {
            return Err(KernelError::NamedPortAccessDenied {
                process_id: self.current_process_id.raw(),
                port_name: name.to_owned(),
            });
        }
        self.connect_to_port_index(index)
    }

    /// Creates a client session through a process-local client-port handle.
    pub fn connect_to_port(&mut self, client_port_handle: u32) -> Result<u32, KernelError> {
        let index = self
            .ports
            .iter()
            .position(|port| {
                port.owner_process_id == self.current_process_id
                    && port.client_open
                    && port.client_handle == Some(client_port_handle)
            })
            .ok_or(KernelError::InvalidPortHandle {
                handle: client_port_handle,
            })?;
        self.connect_to_port_index(index)
    }

    fn connect_to_port_index(&mut self, port_index: usize) -> Result<u32, KernelError> {
        let port = &self.ports[port_index];
        if port.sessions.len() >= port.max_sessions {
            return Err(KernelError::PortSessionLimitReached {
                limit: port.max_sessions,
            });
        }
        let id = self.next_session_id;
        let next_id = id.checked_add(1).ok_or(KernelError::AllocationFailed)?;
        let client_process_id = self.current_process_id;
        let server_process_id = port.owner_process_id;
        let port_id = port.id;
        let is_light = port.is_light;
        self.sessions
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        self.ports[port_index]
            .sessions
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        self.ports[port_index]
            .pending_sessions
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        let client_handle = self.allocate_handle()?;
        self.adjust_process_resource_limit(
            client_process_id,
            LimitableResource::SessionCountMax,
            1,
        )?;
        self.sessions.push(KernelSessionObject {
            id,
            owner_process_id: client_process_id,
            server_process_id,
            client_process_id,
            server_handle: 0,
            client_handle,
            server_open: false,
            client_open: true,
            is_light,
            name: 0,
            port_id: Some(port_id),
            domain_enabled: false,
            domain_objects: Vec::new(),
            next_domain_object_id: 1,
            pending_requests: VecDeque::new(),
            active_request: None,
        });
        self.ports[port_index].sessions.push(id);
        self.ports[port_index].pending_sessions.push_back(id);
        let server_port_handle = self.ports[port_index].server_handle;
        let waiting_server = self
            .threads
            .values()
            .filter(|thread| {
                thread.process_id == server_process_id
                    && thread.state == ThreadState::Waiting(WaitReason::Ipc)
                    && thread
                        .pending_ipc_wait
                        .as_ref()
                        .is_some_and(|wait| wait.handles.contains(&server_port_handle))
            })
            .min_by_key(|thread| (thread.priority, thread.ready_order))
            .map(KernelThread::handle);
        if let Some(server_thread) = waiting_server {
            let wait_index = self
                .threads
                .get(&server_thread)
                .and_then(|thread| thread.pending_ipc_wait.as_ref())
                .and_then(|wait| {
                    wait.handles
                        .iter()
                        .position(|handle| *handle == server_port_handle)
                })
                .ok_or(KernelError::AllocationFailed)?;
            if let Some(thread) = self.threads.get_mut(&server_thread) {
                thread.pending_ipc_incoming = Some((0, wait_index as u64));
            }
            self.wake_thread(server_thread)?;
        }
        self.next_session_id = next_id;
        Ok(client_handle)
    }

    /// Accepts the oldest pending connection on a server port.
    pub fn accept_session(&mut self, server_port_handle: u32) -> Result<u32, KernelError> {
        let port_index = self
            .ports
            .iter()
            .position(|port| {
                port.owner_process_id == self.current_process_id
                    && port.server_open
                    && port.server_handle == server_port_handle
            })
            .ok_or(KernelError::InvalidPortHandle {
                handle: server_port_handle,
            })?;
        let session_id = *self.ports[port_index]
            .pending_sessions
            .front()
            .ok_or(KernelError::NoPendingSession)?;
        let session_index = self
            .sessions
            .iter()
            .position(|session| session.id == session_id)
            .ok_or(KernelError::InvalidSessionHandle {
                handle: session_id as u32,
            })?;
        let server_handle = self.allocate_handle()?;
        let removed = self.ports[port_index].pending_sessions.pop_front();
        if removed != Some(session_id) {
            return Err(KernelError::AllocationFailed);
        }
        self.sessions[session_index].server_handle = server_handle;
        self.sessions[session_index].server_process_id = self.current_process_id;
        self.sessions[session_index].server_open = true;
        Ok(server_handle)
    }

    /// Sets the ThreadLocalRegion base for a guest thread.
    ///
    /// The first 0x100 bytes at this address contain the HIPC MessageBuffer.
    pub fn set_thread_local_region(
        &mut self,
        handle: ThreadHandle,
        address: u64,
    ) -> Result<(), KernelError> {
        if address & 0x1FF != 0 {
            return Err(KernelError::InvalidThreadLocalRegion { address });
        }
        let thread = self
            .threads
            .get_mut(&handle)
            .ok_or(KernelError::InvalidThreadHandle {
                handle: handle.raw(),
            })?;
        thread.thread_local_region = Some(address);
        Ok(())
    }

    fn current_thread_tls(&self) -> Result<(ThreadHandle, u64), KernelError> {
        let handle = self.current_thread.ok_or(KernelError::NoCurrentThread)?;
        let thread = self.thread(handle)?;
        if thread.process_id != self.current_process_id {
            return Err(KernelError::AddressSpaceProcessMismatch {
                expected: self.current_process_id.raw(),
                actual: thread.process_id.raw(),
            });
        }
        let tls = thread
            .thread_local_region
            .ok_or(KernelError::ThreadLocalRegionUnavailable)?;
        Ok((handle, tls))
    }

    fn read_ipc_message(memory: &GuestMemory, tls_address: u64) -> Result<Vec<u8>, KernelError> {
        let mut message = Vec::new();
        message
            .try_reserve_exact(ipc::HIPC_MESSAGE_BUFFER_SIZE)
            .map_err(|_| KernelError::AllocationFailed)?;
        message.resize(ipc::HIPC_MESSAGE_BUFFER_SIZE, 0);
        memory.read(tls_address, &mut message)?;
        let _parsed = ipc::HipcMessage::parse(&message)?;
        Ok(message)
    }

    fn ipc_source_state_flag(transfer_attributes: u8) -> Result<u32, KernelError> {
        match transfer_attributes {
            0 => Ok(MEMORY_STATE_FLAG_IPC_SEND_ALLOWED),
            1 => Ok(MEMORY_STATE_FLAG_IPC_SEND_ALLOWED_TYPE1),
            3 => Ok(MEMORY_STATE_FLAG_IPC_SEND_ALLOWED_TYPE3),
            _ => Err(KernelError::UnsupportedIpcDescriptors),
        }
    }

    fn ipc_target_memory_state(transfer_attributes: u8) -> Result<u32, KernelError> {
        match transfer_attributes {
            0 => Ok(MEMORY_STATE_IPC),
            1 => Ok(MEMORY_STATE_NON_SECURE_IPC),
            3 => Ok(MEMORY_STATE_NON_DEVICE_IPC),
            _ => Err(KernelError::UnsupportedIpcDescriptors),
        }
    }

    fn ipc_server_permissions(kind: ipc::MapDescriptorKind) -> MemoryPermissions {
        match kind {
            ipc::MapDescriptorKind::Send => MemoryPermissions::READ,
            ipc::MapDescriptorKind::Receive | ipc::MapDescriptorKind::Exchange => {
                MemoryPermissions::from_bits(3).unwrap_or(MemoryPermissions::ALL)
            }
        }
    }

    fn ipc_receive_list_spec(
        hipc: &ipc::HipcMessage<'_>,
    ) -> Result<IpcReceiveListSpec, KernelError> {
        let expected_entries = match hipc.receive_list_count {
            0 | 1 => 0,
            2 => 1,
            count => usize::from(count - 2),
        };
        if hipc.receive_list_descriptors.len() != expected_entries {
            return Err(KernelError::UnsupportedIpcDescriptors);
        }
        Ok(IpcReceiveListSpec {
            count: hipc.receive_list_count,
            entries: hipc.receive_list_descriptors.clone(),
        })
    }

    fn read_ipc_receive_list(
        memory: &GuestMemory,
        tls_address: u64,
    ) -> Result<IpcReceiveListSpec, KernelError> {
        let message = Self::read_ipc_message(memory, tls_address)?;
        let hipc = ipc::HipcMessage::parse(&message)?;
        Self::ipc_receive_list_spec(&hipc)
    }

    fn validate_ipc_pointer_range(
        memory: &GuestMemory,
        address: u64,
        size: usize,
        required_permissions: u8,
    ) -> Result<(), KernelError> {
        if size == 0 {
            return Ok(());
        }
        let size_u64 = u64::try_from(size).map_err(|_| KernelError::AllocationFailed)?;
        let end = address
            .checked_add(size_u64)
            .ok_or(KernelError::IpcPointerBufferOutOfRange { address, size })?;
        if end > memory.guest_size() {
            return Err(KernelError::IpcPointerBufferOutOfRange { address, size });
        }
        let page_size = PAGE_SIZE as u64;
        let page_mask = !(page_size - 1);
        let mut page_address = address & page_mask;
        let last_page = (end - 1) & page_mask;
        loop {
            let region = memory.query_region(page_address)?;
            if region.memory_state == switch1_memory::MEMORY_STATE_FREE {
                return Err(KernelError::IpcPointerBufferOutOfRange { address, size });
            }
            let actual = region.permissions.bits();
            if actual & required_permissions != required_permissions {
                return Err(KernelError::IpcPointerBufferPermissionDenied {
                    address: page_address,
                    actual,
                    required: required_permissions,
                });
            }
            if page_address == last_page {
                break;
            }
            page_address = page_address
                .checked_add(page_size)
                .ok_or(KernelError::IpcPointerBufferOutOfRange { address, size })?;
        }
        Ok(())
    }

    fn align_ipc_pointer(value: u64) -> Result<u64, KernelError> {
        value
            .checked_add(0xF)
            .map(|aligned| aligned & !0xF)
            .ok_or(KernelError::AllocationFailed)
    }

    fn allocate_ipc_receive_buffer(
        receive_list: &IpcReceiveListSpec,
        message_buffer_address: u64,
        message_buffer_size: usize,
        message_end_offset: usize,
        pointer_key: &mut usize,
        size: usize,
    ) -> Result<u64, KernelError> {
        if size == 0 {
            return Ok(0);
        }
        match receive_list.count {
            0 => Err(KernelError::IpcPointerReceiveListExhausted { size }),
            1 => {
                let base = message_buffer_address
                    .checked_add(message_end_offset as u64)
                    .ok_or(KernelError::AllocationFailed)?;
                let cursor = base
                    .checked_add(*pointer_key as u64)
                    .ok_or(KernelError::AllocationFailed)?;
                let address = Self::align_ipc_pointer(cursor)?;
                let end = address
                    .checked_add(size as u64)
                    .ok_or(KernelError::AllocationFailed)?;
                let buffer_end = message_buffer_address
                    .checked_add(message_buffer_size as u64)
                    .ok_or(KernelError::AllocationFailed)?;
                if end > buffer_end || end <= address {
                    return Err(KernelError::IpcPointerReceiveListExhausted { size });
                }
                *pointer_key =
                    usize::try_from(end - base).map_err(|_| KernelError::AllocationFailed)?;
                Ok(address)
            }
            2 => {
                let entry = receive_list
                    .entries
                    .first()
                    .ok_or(KernelError::IpcPointerReceiveListExhausted { size })?;
                let base = entry.address;
                let cursor = base
                    .checked_add(*pointer_key as u64)
                    .ok_or(KernelError::AllocationFailed)?;
                let address = Self::align_ipc_pointer(cursor)?;
                let end = address
                    .checked_add(size as u64)
                    .ok_or(KernelError::AllocationFailed)?;
                let buffer_end = base
                    .checked_add(u64::from(entry.size))
                    .ok_or(KernelError::AllocationFailed)?;
                if end > buffer_end || end <= address {
                    return Err(KernelError::IpcPointerReceiveListExhausted { size });
                }
                *pointer_key =
                    usize::try_from(end - base).map_err(|_| KernelError::AllocationFailed)?;
                Ok(address)
            }
            count => {
                let index = *pointer_key;
                let entry = receive_list
                    .entries
                    .get(index)
                    .ok_or(KernelError::IpcPointerReceiveListExhausted { size })?;
                if size > usize::from(entry.size) {
                    return Err(KernelError::IpcPointerReceiveListExhausted { size });
                }
                let end = entry
                    .address
                    .checked_add(size as u64)
                    .ok_or(KernelError::AllocationFailed)?;
                let buffer_end = entry
                    .address
                    .checked_add(u64::from(entry.size))
                    .ok_or(KernelError::AllocationFailed)?;
                if end > buffer_end || end <= entry.address {
                    return Err(KernelError::IpcPointerReceiveListExhausted { size });
                }
                let _ = count;
                Ok(entry.address)
            }
        }
    }

    fn validate_ipc_user_buffer(
        memory: &GuestMemory,
        address: u64,
        size: u64,
    ) -> Result<usize, KernelError> {
        if !address.is_multiple_of(PAGE_SIZE as u64) {
            return Err(KernelError::InvalidIpcUserBufferAddress { address });
        }
        if size == 0 || !size.is_multiple_of(PAGE_SIZE as u64) {
            return Err(KernelError::InvalidIpcUserBufferSize { size });
        }
        let size_usize =
            usize::try_from(size).map_err(|_| KernelError::InvalidIpcUserBufferSize { size })?;
        Self::validate_ipc_pointer_range(
            memory,
            address,
            size_usize,
            MemoryPermissions::READ.bits() | MemoryPermissions::WRITE.bits(),
        )?;
        Ok(size_usize)
    }

    fn prepare_ipc_pointer_buffers(
        memory: &GuestMemory,
        descriptors: &[ipc::PointerDescriptor],
    ) -> Result<(Vec<KernelIpcPointerBuffer>, u64), KernelError> {
        let mut buffers = Vec::new();
        buffers
            .try_reserve_exact(descriptors.len())
            .map_err(|_| KernelError::AllocationFailed)?;
        let mut charge_bytes = 0_u64;
        for descriptor in descriptors {
            let size = usize::from(descriptor.size);
            Self::validate_ipc_pointer_range(
                memory,
                descriptor.address,
                size,
                MemoryPermissions::READ.bits(),
            )?;
            let mut input_data = Vec::new();
            input_data
                .try_reserve_exact(size)
                .map_err(|_| KernelError::AllocationFailed)?;
            input_data.resize(size, 0);
            if size != 0 {
                memory.read(descriptor.address, &mut input_data)?;
                let committed = size
                    .div_ceil(PAGE_SIZE)
                    .checked_mul(PAGE_SIZE)
                    .ok_or(KernelError::AllocationFailed)?;
                charge_bytes = charge_bytes
                    .checked_add(
                        u64::try_from(committed).map_err(|_| KernelError::AllocationFailed)?,
                    )
                    .ok_or(KernelError::AllocationFailed)?;
            }
            buffers.push(KernelIpcPointerBuffer {
                descriptor: *descriptor,
                input_data,
            });
        }
        Ok((buffers, charge_bytes))
    }

    fn map_ipc_pointer_buffers_to_server(
        request: &mut KernelIpcRequest,
        receive_list: &IpcReceiveListSpec,
        server_tls_address: u64,
        server_memory: &mut GuestMemory,
    ) -> Result<(), KernelError> {
        Self::validate_memory_owner(request.server_process_id, server_memory)?;
        if request.pointer_buffers.is_empty() {
            return Ok(());
        }
        let hipc = ipc::HipcMessage::parse(&request.message)?;
        let message_end = hipc
            .raw_data_offset
            .checked_add(hipc.raw_data.len())
            .ok_or(KernelError::AllocationFailed)?;
        if hipc.pointer_descriptors.len() != request.pointer_buffers.len() {
            return Err(KernelError::UnsupportedIpcDescriptors);
        }

        let mut planned = Vec::new();
        planned
            .try_reserve_exact(request.pointer_buffers.len())
            .map_err(|_| KernelError::AllocationFailed)?;
        let mut pointer_key = 0_usize;
        for buffer in &request.pointer_buffers {
            let size = buffer.input_data.len();
            if receive_list.count > 2 {
                pointer_key = usize::from(buffer.descriptor.index);
            }
            let destination = Self::allocate_ipc_receive_buffer(
                receive_list,
                server_tls_address,
                ipc::HIPC_MESSAGE_BUFFER_SIZE,
                message_end,
                &mut pointer_key,
                size,
            )?;
            if size != 0 {
                Self::validate_ipc_pointer_range(
                    server_memory,
                    destination,
                    size,
                    MemoryPermissions::WRITE.bits(),
                )?;
                let mut original = Vec::new();
                original
                    .try_reserve_exact(size)
                    .map_err(|_| KernelError::AllocationFailed)?;
                original.resize(size, 0);
                server_memory.read(destination, &mut original)?;
                planned.push((
                    buffer.descriptor,
                    destination,
                    original,
                    buffer.input_data.clone(),
                ));
            } else {
                planned.push((buffer.descriptor, destination, Vec::new(), Vec::new()));
            }
        }

        for (descriptor, destination, _, bytes) in &planned {
            if !bytes.is_empty()
                && let Err(error) = server_memory.write(*destination, bytes)
            {
                for (rollback_descriptor, rollback_address, original, _) in planned.iter() {
                    if !original.is_empty() {
                        let _ = server_memory.write(*rollback_address, original);
                    }
                    let _ = ipc::rewrite_pointer_descriptor_address(
                        &mut request.message,
                        rollback_descriptor,
                        rollback_descriptor.address,
                    );
                }
                return Err(error.into());
            }
            ipc::rewrite_pointer_descriptor_address(
                &mut request.message,
                descriptor,
                *destination,
            )?;
        }
        Ok(())
    }

    fn prepare_ipc_map_buffers(
        memory: &GuestMemory,
        descriptors: &[ipc::MapDescriptor],
    ) -> Result<(Vec<KernelIpcMapBuffer>, u64), KernelError> {
        let mut buffers = Vec::new();
        buffers
            .try_reserve_exact(descriptors.len())
            .map_err(|_| KernelError::AllocationFailed)?;
        let mut charge_bytes = 0_u64;

        for descriptor in descriptors {
            let source_state_flag = Self::ipc_source_state_flag(descriptor.transfer_attributes)?;
            let size =
                usize::try_from(descriptor.size).map_err(|_| KernelError::AllocationFailed)?;
            let end = descriptor.address.checked_add(descriptor.size).ok_or(
                KernelError::IpcBufferOutOfRange {
                    address: descriptor.address,
                    size: descriptor.size,
                },
            )?;
            if descriptor.size == 0 || end > memory.guest_size() {
                return Err(KernelError::IpcBufferOutOfRange {
                    address: descriptor.address,
                    size: descriptor.size,
                });
            }

            let page_size = PAGE_SIZE as u64;
            let page_mask = !(page_size - 1);
            let first_page = descriptor.address & page_mask;
            let last_page = (end - 1) & page_mask;
            let client_offset = usize::try_from(descriptor.address - first_page)
                .map_err(|_| KernelError::AllocationFailed)?;
            let span = client_offset
                .checked_add(size)
                .ok_or(KernelError::AllocationFailed)?;
            let allocation_size = span
                .div_ceil(PAGE_SIZE)
                .checked_mul(PAGE_SIZE)
                .ok_or(KernelError::AllocationFailed)?;

            let required_permissions = match descriptor.kind {
                ipc::MapDescriptorKind::Send => MemoryPermissions::READ.bits(),
                ipc::MapDescriptorKind::Receive => MemoryPermissions::WRITE.bits(),
                ipc::MapDescriptorKind::Exchange => {
                    MemoryPermissions::READ.bits() | MemoryPermissions::WRITE.bits()
                }
            };
            let mut page_address = first_page;
            loop {
                let region = memory.query_region(page_address)?;
                if region.memory_state & source_state_flag == 0 {
                    return Err(KernelError::IpcBufferStateDenied {
                        address: page_address,
                        actual: region.memory_state,
                        required: source_state_flag,
                    });
                }
                if region.attributes & 0x09 != 0 {
                    return Err(KernelError::IpcBufferStateDenied {
                        address: page_address,
                        actual: region.attributes,
                        required: 0,
                    });
                }
                let actual_permissions = region.permissions.bits();
                if actual_permissions & required_permissions != required_permissions {
                    return Err(KernelError::IpcBufferPermissionDenied {
                        address: page_address,
                        actual: actual_permissions,
                        required: required_permissions,
                    });
                }
                if page_address == last_page {
                    break;
                }
                page_address = page_address.checked_add(page_size).ok_or(
                    KernelError::IpcBufferOutOfRange {
                        address: descriptor.address,
                        size: descriptor.size,
                    },
                )?;
            }

            charge_bytes = charge_bytes
                .checked_add(
                    u64::try_from(allocation_size).map_err(|_| KernelError::AllocationFailed)?,
                )
                .ok_or(KernelError::AllocationFailed)?;
            buffers.push(KernelIpcMapBuffer {
                descriptor: *descriptor,
                client_address: descriptor.address,
                client_offset,
                size,
                allocation_size,
                input_data: None,
                server_base: None,
                server_address: None,
            });
        }

        Ok((buffers, charge_bytes))
    }

    fn snapshot_ipc_map_inputs(
        memory: &GuestMemory,
        buffers: &mut [KernelIpcMapBuffer],
    ) -> Result<(), KernelError> {
        for buffer in buffers {
            if matches!(
                buffer.descriptor.kind,
                ipc::MapDescriptorKind::Send | ipc::MapDescriptorKind::Exchange
            ) {
                let mut bytes = Vec::new();
                bytes
                    .try_reserve_exact(buffer.size)
                    .map_err(|_| KernelError::AllocationFailed)?;
                bytes.resize(buffer.size, 0);
                memory.read(buffer.client_address, &mut bytes)?;
                buffer.input_data = Some(bytes);
            }
        }
        Ok(())
    }

    fn map_ipc_buffers_to_server(
        request: &mut KernelIpcRequest,
        server_memory: &mut GuestMemory,
    ) -> Result<(), KernelError> {
        Self::validate_memory_owner(request.server_process_id, server_memory)?;
        let mut allocated = Vec::new();
        allocated
            .try_reserve_exact(request.map_buffers.len())
            .map_err(|_| KernelError::AllocationFailed)?;
        let mut release_ranges = Vec::new();
        release_ranges
            .try_reserve_exact(request.map_buffers.len())
            .map_err(|_| KernelError::AllocationFailed)?;

        let result = (|| {
            for (index, buffer) in request.map_buffers.iter_mut().enumerate() {
                if buffer.server_base.is_some() {
                    continue;
                }
                let state = Self::ipc_target_memory_state(buffer.descriptor.transfer_attributes)?;
                let base =
                    server_memory.reserve_highest_free_range(buffer.allocation_size, state)?;
                allocated.push((index, base, buffer.allocation_size, state));
                release_ranges.push((base, buffer.allocation_size, state));
                let server_address = base.checked_add(buffer.client_offset as u64).ok_or(
                    KernelError::IpcBufferOutOfRange {
                        address: base,
                        size: buffer.size as u64,
                    },
                )?;

                if let Some(input_data) = buffer.input_data.as_ref() {
                    server_memory.write(server_address, input_data)?;
                }
                server_memory.set_permissions(
                    base,
                    buffer.allocation_size,
                    Self::ipc_server_permissions(buffer.descriptor.kind),
                )?;
                ipc::rewrite_map_descriptor_address(
                    &mut request.message,
                    &buffer.descriptor,
                    server_address,
                )?;
                buffer.server_base = Some(base);
                buffer.server_address = Some(server_address);
            }
            Ok(())
        })();

        if let Err(error) = result {
            for (index, _, _, _) in allocated {
                let buffer = &mut request.map_buffers[index];
                buffer.server_base = None;
                buffer.server_address = None;
                ipc::rewrite_map_descriptor_address(
                    &mut request.message,
                    &buffer.descriptor,
                    buffer.client_address,
                )?;
            }
            server_memory.release_memory_states_atomic(&release_ranges)?;
            return Err(error);
        }
        Ok(())
    }

    fn deliver_ipc_request_to_server(
        request: &mut KernelIpcRequest,
        receive_list: &IpcReceiveListSpec,
        tls_address: u64,
        index_address: u64,
        handle_index: usize,
        server_memory: &mut GuestMemory,
    ) -> Result<(), KernelError> {
        Self::map_ipc_buffers_to_server(request, server_memory)?;
        let message_end = {
            let hipc = ipc::HipcMessage::parse(&request.message)?;
            hipc.raw_data_offset
                .checked_add(hipc.raw_data.len())
                .ok_or(KernelError::AllocationFailed)?
        };
        let message = request
            .message
            .get(..message_end)
            .ok_or(KernelError::UnsupportedIpcDescriptors)?;
        if let Err(error) = server_memory.write(tls_address, message) {
            Self::release_server_ipc_mapping_state(request, server_memory)?;
            return Err(error.into());
        }
        if let Err(error) = Self::map_ipc_pointer_buffers_to_server(
            request,
            receive_list,
            tls_address,
            server_memory,
        ) {
            Self::release_server_ipc_mapping_state(request, server_memory)?;
            return Err(error);
        }
        let message = request
            .message
            .get(..message_end)
            .ok_or(KernelError::UnsupportedIpcDescriptors)?;
        if let Err(error) = server_memory
            .write(tls_address, message)
            .and_then(|()| server_memory.write_u32(index_address, handle_index as u32))
        {
            Self::release_server_ipc_mapping_state(request, server_memory)?;
            return Err(error.into());
        }
        Ok(())
    }

    fn release_server_ipc_mapping_state(
        request: &mut KernelIpcRequest,
        server_memory: &mut GuestMemory,
    ) -> Result<(), KernelError> {
        let mut ranges = Vec::new();
        ranges
            .try_reserve_exact(request.map_buffers.len())
            .map_err(|_| KernelError::AllocationFailed)?;
        for buffer in &request.map_buffers {
            if let Some(base) = buffer.server_base {
                ranges.push((
                    base,
                    buffer.allocation_size,
                    Self::ipc_target_memory_state(buffer.descriptor.transfer_attributes)?,
                ));
            }
        }
        server_memory.release_memory_states_atomic(&ranges)?;
        for buffer in &mut request.map_buffers {
            buffer.server_base = None;
            buffer.server_address = None;
        }
        Ok(())
    }

    fn collect_ipc_pointer_outputs(
        request: &KernelIpcRequest,
        response: &mut [u8],
        server_memory: &GuestMemory,
    ) -> Result<Vec<PendingIpcBufferWrite>, KernelError> {
        let response_hipc = ipc::HipcMessage::parse(response)?;
        if response_hipc.pointer_descriptors.is_empty() {
            return Ok(Vec::new());
        }
        let message_end = response_hipc
            .raw_data_offset
            .checked_add(response_hipc.raw_data.len())
            .ok_or(KernelError::AllocationFailed)?;
        let mut writes = Vec::new();
        writes
            .try_reserve_exact(response_hipc.pointer_descriptors.len())
            .map_err(|_| KernelError::AllocationFailed)?;
        let mut pointer_key = 0_usize;

        for descriptor in &response_hipc.pointer_descriptors {
            let size = usize::from(descriptor.size);
            if size == 0 {
                ipc::rewrite_pointer_descriptor_address(response, descriptor, 0)?;
                continue;
            }
            Self::validate_ipc_pointer_range(
                server_memory,
                descriptor.address,
                size,
                MemoryPermissions::READ.bits(),
            )?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(size)
                .map_err(|_| KernelError::AllocationFailed)?;
            bytes.resize(size, 0);
            server_memory.read(descriptor.address, &mut bytes)?;

            if request.client_receive_list.count > 2 {
                pointer_key = usize::from(descriptor.index);
            }
            let destination = Self::allocate_ipc_receive_buffer(
                &request.client_receive_list,
                request.client_buffer_address,
                request.client_buffer_size,
                message_end,
                &mut pointer_key,
                size,
            )?;
            if destination >= (1_u64 << 39)
                || destination
                    .checked_add(size as u64)
                    .is_none_or(|end| end > (1_u64 << 39))
            {
                return Err(KernelError::IpcPointerBufferOutOfRange {
                    address: destination,
                    size,
                });
            }
            ipc::rewrite_pointer_descriptor_address(response, descriptor, destination)?;
            writes.push(PendingIpcBufferWrite {
                client_address: destination,
                bytes,
            });
        }
        Ok(writes)
    }

    fn collect_ipc_buffer_outputs(
        request: &KernelIpcRequest,
        server_memory: &mut GuestMemory,
    ) -> Result<Vec<PendingIpcBufferWrite>, KernelError> {
        let output_count = request
            .map_buffers
            .iter()
            .filter(|buffer| {
                matches!(
                    buffer.descriptor.kind,
                    ipc::MapDescriptorKind::Receive | ipc::MapDescriptorKind::Exchange
                )
            })
            .count();
        let mut writes = Vec::new();
        writes
            .try_reserve_exact(output_count)
            .map_err(|_| KernelError::AllocationFailed)?;
        for buffer in &request.map_buffers {
            if !matches!(
                buffer.descriptor.kind,
                ipc::MapDescriptorKind::Receive | ipc::MapDescriptorKind::Exchange
            ) {
                continue;
            }
            let base = buffer
                .server_base
                .ok_or(KernelError::UnsupportedIpcDescriptors)?;
            let server_address = buffer
                .server_address
                .ok_or(KernelError::UnsupportedIpcDescriptors)?;
            server_memory.set_permissions(base, buffer.allocation_size, MemoryPermissions::ALL)?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(buffer.size)
                .map_err(|_| KernelError::AllocationFailed)?;
            bytes.resize(buffer.size, 0);
            server_memory.read(server_address, &mut bytes)?;
            writes.push(PendingIpcBufferWrite {
                client_address: buffer.client_address,
                bytes,
            });
        }
        Ok(writes)
    }

    fn release_ipc_buffer_mappings(
        &mut self,
        request: &mut KernelIpcRequest,
        server_memory: &mut GuestMemory,
    ) -> Result<(), KernelError> {
        let mut ranges = Vec::new();
        ranges
            .try_reserve_exact(request.map_buffers.len())
            .map_err(|_| KernelError::AllocationFailed)?;
        for buffer in &request.map_buffers {
            if let Some(base) = buffer.server_base {
                ranges.push((
                    base,
                    buffer.allocation_size,
                    Self::ipc_target_memory_state(buffer.descriptor.transfer_attributes)?,
                ));
            }
        }
        server_memory.release_memory_states_atomic(&ranges)?;
        if request.ipc_charge_bytes != 0 {
            self.release_process_memory(
                request.server_process_id,
                ProcessMemoryClass::Ipc,
                request.ipc_charge_bytes,
            )?;
            request.ipc_charge_bytes = 0;
        }
        for buffer in &mut request.map_buffers {
            buffer.server_base = None;
            buffer.server_address = None;
            buffer.input_data = None;
        }
        Ok(())
    }

    fn transfer_ipc_handles(
        &mut self,
        source_process: ProcessId,
        destination_process: ProcessId,
        message: &mut [u8],
        transfer: IpcHandleTransfer<'_>,
    ) -> Result<(), KernelError> {
        let IpcHandleTransfer {
            copy_handles,
            copy_offsets,
            move_handles,
            move_offsets,
        } = transfer;
        if copy_handles.len() != copy_offsets.len() || move_handles.len() != move_offsets.len() {
            return Err(KernelError::UnsupportedIpcHandles);
        }
        let destination_exists = self
            .processes
            .iter()
            .any(|process| process.id == destination_process);
        let source_index = self
            .processes
            .iter()
            .position(|process| process.id == source_process)
            .ok_or(KernelError::InvalidProcessId {
                id: source_process.raw(),
            })?;
        if !destination_exists {
            return Err(KernelError::InvalidProcessId {
                id: destination_process.raw(),
            });
        }

        let mut moving_seen = Vec::new();
        moving_seen
            .try_reserve_exact(move_handles.len())
            .map_err(|_| KernelError::AllocationFailed)?;

        for raw in copy_handles.iter().chain(move_handles.iter()).copied() {
            let memory_entry = self.processes[source_index]
                .handles
                .iter()
                .find(|entry| entry.handle.raw() == raw)
                .copied();
            if let Some(entry) = memory_entry {
                if !entry.rights.contains(MemoryHandleRights::DUPLICATE) {
                    return Err(KernelError::MemoryHandleRightsViolation { handle: raw });
                }
            } else {
                let event_handle = EventHandle(raw);
                if self.event_handle_owners.get(&event_handle) != Some(&source_process)
                    || self.canonical_event_handle(event_handle).is_none()
                {
                    return Err(KernelError::UnsupportedIpcHandles);
                }
            }
        }

        for raw in move_handles.iter().copied() {
            if moving_seen.contains(&raw) {
                return Err(KernelError::UnsupportedIpcHandles);
            }
            moving_seen.push(raw);
            let memory_entry = self.processes[source_index]
                .handles
                .iter()
                .find(|entry| entry.handle.raw() == raw)
                .copied();
            if let Some(entry) = memory_entry {
                if !entry.rights.contains(MemoryHandleRights::CLOSE) {
                    return Err(KernelError::MemoryHandleRightsViolation { handle: raw });
                }
                match entry.object {
                    ProcessMemoryObject::Shared(id) => {
                        if self.process_has_object_mapping(
                            source_process,
                            ProcessMemoryObject::Shared(id),
                        ) {
                            return Err(KernelError::MemoryObjectBusy { handle: raw });
                        }
                    }
                    ProcessMemoryObject::Transfer(id) => {
                        let object = self
                            .transfer_memories
                            .iter()
                            .find(|object| object.id == id)
                            .ok_or(KernelError::UnsupportedIpcHandles)?;
                        if object.owner == source_process
                            || self.process_has_object_mapping(
                                source_process,
                                ProcessMemoryObject::Transfer(id),
                            )
                        {
                            return Err(KernelError::MemoryObjectBusy { handle: raw });
                        }
                    }
                }
            } else {
                let event_handle = EventHandle(raw);
                if self.event_handle_is_in_use(event_handle) {
                    return Err(KernelError::EventHandleBusy { handle: raw });
                }
            }
        }

        if source_process == destination_process
            && copy_handles.iter().chain(move_handles.iter()).any(|raw| {
                self.processes[source_index]
                    .handles
                    .iter()
                    .find(|entry| entry.handle.raw() == *raw)
                    .is_some_and(|entry| matches!(entry.object, ProcessMemoryObject::Transfer(_)))
            })
        {
            return Err(KernelError::UnsupportedIpcHandles);
        }

        let total = copy_handles
            .len()
            .checked_add(move_handles.len())
            .ok_or(KernelError::AllocationFailed)?;
        let mut translated = Vec::new();
        translated
            .try_reserve_exact(total)
            .map_err(|_| KernelError::AllocationFailed)?;
        let mut duplicates = Vec::new();
        duplicates
            .try_reserve_exact(total)
            .map_err(|_| KernelError::AllocationFailed)?;

        for raw in copy_handles.iter().chain(move_handles.iter()).copied() {
            let is_memory_handle = self.processes[source_index]
                .handles
                .iter()
                .any(|entry| entry.handle.raw() == raw);
            let duplicate = if is_memory_handle {
                self.duplicate_memory_handle(source_process, destination_process, MemoryHandle(raw))
                    .map(|handle| IpcTransferredHandle::Memory(handle.raw()))
            } else {
                self.duplicate_event_handle(source_process, destination_process, EventHandle(raw))
                    .map(IpcTransferredHandle::Event)
            };
            match duplicate {
                Ok(created) => {
                    let raw_duplicate = match created {
                        IpcTransferredHandle::Memory(raw) => raw,
                        IpcTransferredHandle::Event(handle) => handle.raw(),
                    };
                    translated.push(raw_duplicate);
                    duplicates.push(created);
                }
                Err(error) => {
                    for created in duplicates.iter().copied() {
                        match created {
                            IpcTransferredHandle::Memory(raw) => {
                                let _ = self.close_process_memory_handle(
                                    destination_process,
                                    MemoryHandle(raw),
                                    None,
                                );
                            }
                            IpcTransferredHandle::Event(handle) => {
                                let _ = self
                                    .close_event_handle_for_process(destination_process, handle);
                            }
                        }
                    }
                    return Err(error);
                }
            }
        }

        for raw in move_handles.iter().copied() {
            let is_memory_handle = self.processes[source_index]
                .handles
                .iter()
                .any(|entry| entry.handle.raw() == raw);
            let close_result = if is_memory_handle {
                self.close_process_memory_handle(source_process, MemoryHandle(raw), None)
            } else {
                self.close_event_handle_for_process(source_process, EventHandle(raw))
            };
            if let Err(error) = close_result {
                for created in duplicates.iter().copied() {
                    match created {
                        IpcTransferredHandle::Memory(raw) => {
                            let _ = self.close_process_memory_handle(
                                destination_process,
                                MemoryHandle(raw),
                                None,
                            );
                        }
                        IpcTransferredHandle::Event(handle) => {
                            let _ =
                                self.close_event_handle_for_process(destination_process, handle);
                        }
                    }
                }
                return Err(error);
            }
        }

        for (offset, raw) in copy_offsets.iter().copied().zip(translated.iter().copied()) {
            let end = offset.checked_add(4).ok_or(KernelError::AllocationFailed)?;
            let field = message
                .get_mut(offset..end)
                .ok_or(KernelError::UnsupportedIpcHandles)?;
            field.copy_from_slice(&raw.to_le_bytes());
        }
        let move_start = copy_handles.len();
        for (offset, raw) in move_offsets
            .iter()
            .copied()
            .zip(translated[move_start..].iter().copied())
        {
            let end = offset.checked_add(4).ok_or(KernelError::AllocationFailed)?;
            let field = message
                .get_mut(offset..end)
                .ok_or(KernelError::UnsupportedIpcHandles)?;
            field.copy_from_slice(&raw.to_le_bytes());
        }
        Ok(())
    }

    /// Sends a synchronous CMIF request from the caller's TLS MessageBuffer.
    pub fn send_sync_request(
        &mut self,
        session_handle: u32,
        cpu: &mut Aarch64Cpu,
        memory: &mut GuestMemory,
    ) -> Result<SvcAction, KernelError> {
        let (client_thread, tls_address) = self.current_thread_tls()?;
        self.send_ipc_request_from_buffer(
            IpcRequestSubmission {
                session_handle,
                client_thread: Some(client_thread),
                client_buffer_address: tls_address,
                client_buffer_size: ipc::HIPC_MESSAGE_BUFFER_SIZE,
                client_tls_address: tls_address,
                async_event_handle: None,
            },
            cpu,
            memory,
        )
    }

    /// Sends a synchronous CMIF request from a caller-supplied page-aligned buffer.
    pub fn send_sync_request_with_user_buffer(
        &mut self,
        address: u64,
        size: u64,
        session_handle: u32,
        cpu: &mut Aarch64Cpu,
        memory: &mut GuestMemory,
    ) -> Result<SvcAction, KernelError> {
        let (client_thread, tls_address) = self.current_thread_tls()?;
        let size = Self::validate_ipc_user_buffer(memory, address, size)?;
        self.send_ipc_request_from_buffer(
            IpcRequestSubmission {
                session_handle,
                client_thread: Some(client_thread),
                client_buffer_address: address,
                client_buffer_size: size,
                client_tls_address: tls_address,
                async_event_handle: None,
            },
            cpu,
            memory,
        )
    }

    /// Starts an asynchronous CMIF request and returns its auto-reset completion event.
    pub fn send_async_request_with_user_buffer(
        &mut self,
        address: u64,
        size: u64,
        session_handle: u32,
        cpu: &mut Aarch64Cpu,
        memory: &mut GuestMemory,
    ) -> Result<(SvcAction, EventHandle), KernelError> {
        let (_caller_thread, tls_address) = self.current_thread_tls()?;
        let size = Self::validate_ipc_user_buffer(memory, address, size)?;
        let event = self.create_event(EventResetMode::Auto)?;
        match self.send_ipc_request_from_buffer(
            IpcRequestSubmission {
                session_handle,
                client_thread: None,
                client_buffer_address: address,
                client_buffer_size: size,
                client_tls_address: tls_address,
                async_event_handle: Some(event),
            },
            cpu,
            memory,
        ) {
            Ok(action) => Ok((action, event)),
            Err(error) => {
                self.discard_new_ipc_event(event)?;
                Err(error)
            }
        }
    }

    fn discard_new_ipc_event(&mut self, handle: EventHandle) -> Result<(), KernelError> {
        self.close_event_handle_for_process(self.current_process_id, handle)
    }

    fn send_ipc_request_from_buffer(
        &mut self,
        submission: IpcRequestSubmission,
        cpu: &mut Aarch64Cpu,
        memory: &mut GuestMemory,
    ) -> Result<SvcAction, KernelError> {
        let IpcRequestSubmission {
            session_handle,
            client_thread,
            client_buffer_address,
            client_buffer_size,
            client_tls_address,
            async_event_handle,
        } = submission;
        if client_thread.is_none() && async_event_handle.is_none() {
            return Err(KernelError::AllocationFailed);
        }
        if let Some(event) = async_event_handle
            && !self
                .events
                .get(&event)
                .is_some_and(|entry| entry.owner_process_id == self.current_process_id)
        {
            return Err(KernelError::InvalidEventHandle {
                handle: event.raw(),
            });
        }
        let mut message = Self::read_ipc_message(memory, client_buffer_address)?;
        let (
            copy_handles,
            copy_offsets,
            move_handles,
            move_offsets,
            map_descriptors,
            pointer_descriptors,
            client_receive_list,
            domain,
            manager_command,
        ) = {
            let hipc = ipc::HipcMessage::parse(&message)?;
            if !matches!(hipc.message_type, 1 | 3 | 4 | 6 | 7) {
                return Err(KernelError::IpcFormat(
                    ipc::IpcFormatError::InvalidHipcMessageType {
                        value: hipc.message_type,
                    },
                ));
            }
            let cmif = ipc::CmifRequest::parse(&hipc)?;
            let manager_command = if matches!(hipc.message_type, 3 | 7) {
                Some((cmif.method_id, cmif.parameters.len()))
            } else {
                None
            };
            let domain = if cmif.is_domain {
                Some(KernelIpcDomainRequest {
                    target_object_id: cmif
                        .domain_object_id
                        .ok_or(KernelError::UnsupportedIpcDescriptors)?,
                    request_kind: cmif
                        .domain_request_kind
                        .ok_or(KernelError::UnsupportedIpcDescriptors)?,
                    input_objects: cmif.domain_input_objects.clone(),
                })
            } else {
                None
            };
            (
                hipc.copy_handles.clone(),
                hipc.copy_handle_offsets.clone(),
                hipc.move_handles.clone(),
                hipc.move_handle_offsets.clone(),
                hipc.map_descriptors.clone(),
                hipc.pointer_descriptors.clone(),
                Self::ipc_receive_list_spec(&hipc)?,
                domain,
                manager_command,
            )
        };
        let session_index = self
            .sessions
            .iter()
            .position(|session| {
                session.client_process_id == self.current_process_id
                    && session.client_handle == session_handle
                    && session.client_open
            })
            .ok_or(KernelError::InvalidSessionHandle {
                handle: session_handle,
            })?;
        if !self.sessions[session_index].server_open {
            return Err(KernelError::SessionRemoteClosed);
        }
        let server_process = self.sessions[session_index].server_process_id;
        let server_handle = self.sessions[session_index].server_handle;
        if let Some((command_id, parameter_size)) = manager_command {
            if command_id != 0 {
                return Err(KernelError::UnsupportedIpcManagerCommand { command_id });
            }
            if parameter_size != 0
                || domain.is_some()
                || !copy_handles.is_empty()
                || !move_handles.is_empty()
                || !map_descriptors.is_empty()
                || !pointer_descriptors.is_empty()
                || client_receive_list.count != 0
            {
                return Err(KernelError::UnsupportedIpcDescriptors);
            }
            let root_object_id =
                self.convert_session_to_domain_for_process(server_process, server_handle)?;
            let response = Self::encode_cmif_manager_domain_reply(root_object_id)?;
            if client_thread.is_some() {
                memory.write(client_buffer_address, &response)?;
            } else {
                let event = async_event_handle.ok_or(KernelError::SessionRemoteClosed)?;
                self.pending_async_ipc_responses
                    .try_reserve(1)
                    .map_err(|_| KernelError::AllocationFailed)?;
                self.pending_async_ipc_responses
                    .push(PendingAsyncIpcResponse {
                        client_process_id: self.current_process_id,
                        message_address: client_buffer_address,
                        message: response,
                        buffer_writes: Vec::new(),
                        event_handle: event,
                    });
                self.signal_event_internal(event)?;
            }
            cpu.set_register(0, u64::from(RESULT_SUCCESS))?;
            return Ok(SvcAction::Returned);
        }
        if let Some(domain_request) = domain.as_ref() {
            let session = &self.sessions[session_index];
            if !session.domain_enabled {
                return Err(KernelError::SessionNotInDomain {
                    handle: session_handle,
                });
            }
            if !session
                .domain_objects
                .contains(&domain_request.target_object_id)
            {
                return Err(KernelError::InvalidDomainObjectId {
                    session_handle,
                    object_id: domain_request.target_object_id,
                });
            }
            for object_id in &domain_request.input_objects {
                if !session.domain_objects.contains(object_id) {
                    return Err(KernelError::InvalidDomainObjectId {
                        session_handle,
                        object_id: *object_id,
                    });
                }
            }
            if domain_request.request_kind == ipc::CmifDomainRequestKind::Release {
                if !copy_handles.is_empty()
                    || !move_handles.is_empty()
                    || !map_descriptors.is_empty()
                    || !pointer_descriptors.is_empty()
                    || client_receive_list.count != 0
                {
                    return Err(KernelError::UnsupportedIpcDescriptors);
                }
                self.release_domain_object_for_process(
                    server_process,
                    server_handle,
                    domain_request.target_object_id,
                )?;
                let response = Self::encode_cmif_domain_release_reply()?;
                if client_thread.is_some() {
                    memory.write(client_buffer_address, &response)?;
                } else {
                    let event = async_event_handle.ok_or(KernelError::SessionRemoteClosed)?;
                    self.pending_async_ipc_responses
                        .try_reserve(1)
                        .map_err(|_| KernelError::AllocationFailed)?;
                    self.pending_async_ipc_responses
                        .push(PendingAsyncIpcResponse {
                            client_process_id: self.current_process_id,
                            message_address: client_buffer_address,
                            message: response,
                            buffer_writes: Vec::new(),
                            event_handle: event,
                        });
                    self.signal_event_internal(event)?;
                }
                cpu.set_register(0, u64::from(RESULT_SUCCESS))?;
                return Ok(SvcAction::Returned);
            }
        }
        self.sessions[session_index]
            .pending_requests
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        let request_id = self.next_ipc_request_id;
        let next_request_id = request_id
            .checked_add(1)
            .ok_or(KernelError::AllocationFailed)?;
        let (mut map_buffers, map_charge_bytes) =
            Self::prepare_ipc_map_buffers(memory, &map_descriptors)?;
        let (pointer_buffers, pointer_charge_bytes) =
            Self::prepare_ipc_pointer_buffers(memory, &pointer_descriptors)?;
        let ipc_charge_bytes = map_charge_bytes
            .checked_add(pointer_charge_bytes)
            .ok_or(KernelError::AllocationFailed)?;
        if ipc_charge_bytes != 0 {
            self.reserve_process_memory(server_process, ProcessMemoryClass::Ipc, ipc_charge_bytes)?;
        }
        if let Err(error) = Self::snapshot_ipc_map_inputs(memory, &mut map_buffers) {
            if ipc_charge_bytes != 0 {
                self.release_process_memory(
                    server_process,
                    ProcessMemoryClass::Ipc,
                    ipc_charge_bytes,
                )?;
            }
            return Err(error);
        }
        if let Err(error) = self.transfer_ipc_handles(
            self.current_process_id,
            server_process,
            &mut message,
            IpcHandleTransfer {
                copy_handles: &copy_handles,
                copy_offsets: &copy_offsets,
                move_handles: &move_handles,
                move_offsets: &move_offsets,
            },
        ) {
            if ipc_charge_bytes != 0 {
                self.release_process_memory(
                    server_process,
                    ProcessMemoryClass::Ipc,
                    ipc_charge_bytes,
                )?;
            }
            return Err(error);
        }
        let request = KernelIpcRequest {
            id: request_id,
            client_process_id: self.current_process_id,
            server_process_id: server_process,
            client_thread,
            client_tls_address,
            client_buffer_address,
            client_buffer_size,
            async_event_handle,
            client_cancelled: false,
            message,
            domain,
            map_buffers,
            pointer_buffers,
            client_receive_list,
            ipc_charge_bytes,
        };
        self.sessions[session_index]
            .pending_requests
            .push_back(request);
        self.next_ipc_request_id = next_request_id;

        let waiting_server = self
            .threads
            .values()
            .filter(|thread| {
                thread.process_id == server_process
                    && thread.state == ThreadState::Waiting(WaitReason::Ipc)
                    && thread
                        .pending_ipc_wait
                        .as_ref()
                        .is_some_and(|wait| wait.handles.contains(&server_handle))
            })
            .min_by_key(|thread| (thread.priority, thread.ready_order))
            .map(KernelThread::handle);
        if let Some(server_thread) = waiting_server {
            let index = self
                .threads
                .get(&server_thread)
                .and_then(|thread| thread.pending_ipc_wait.as_ref())
                .and_then(|wait| {
                    wait.handles
                        .iter()
                        .position(|handle| *handle == server_handle)
                })
                .ok_or(KernelError::AllocationFailed)?;
            let pending = self.sessions[session_index]
                .pending_requests
                .pop_front()
                .ok_or(KernelError::AllocationFailed)?;
            let pending_id = pending.id;
            self.sessions[session_index].active_request = Some(pending);
            if let Some(thread) = self.threads.get_mut(&server_thread) {
                thread.pending_ipc_incoming = Some((pending_id, index as u64));
            }
            self.wake_thread(server_thread)?;
        }

        if let Some(client_thread) = client_thread {
            let client =
                self.threads
                    .get_mut(&client_thread)
                    .ok_or(KernelError::InvalidThreadHandle {
                        handle: client_thread.raw(),
                    })?;
            client.state = ThreadState::Waiting(WaitReason::Ipc);
            client.wake_deadline_ns = None;
            self.current_thread = None;
            self.schedule_next()?;
            let _ = cpu;
            Ok(SvcAction::Reschedule)
        } else {
            let _ = cpu;
            Ok(SvcAction::Returned)
        }
    }

    /// Replies to the active request (when reply_target is non-zero), then
    /// waits for the first request/session notification in the supplied handle set.
    pub fn reply_and_receive(
        &mut self,
        handles: &[u32],
        reply_target: u32,
        timeout_ns: i64,
        index_address: u64,
        cpu: &mut Aarch64Cpu,
        memory: &mut GuestMemory,
    ) -> Result<SvcAction, KernelError> {
        if handles.len() > 0x40 {
            return Err(KernelError::InvalidWaitCount {
                count: handles.len() as i32,
            });
        }
        if timeout_ns < -1 {
            return Err(KernelError::InvalidWaitTimeout { timeout_ns });
        }
        let (server_thread, tls_address) = self.current_thread_tls()?;
        let server_receive_list = Self::read_ipc_receive_list(memory, tls_address)?;

        if reply_target != 0 {
            let session_index = self
                .sessions
                .iter()
                .position(|session| {
                    session.server_process_id == self.current_process_id
                        && session.server_handle == reply_target
                        && session.server_open
                })
                .ok_or(KernelError::InvalidSessionHandle {
                    handle: reply_target,
                })?;
            if self.sessions[session_index].active_request.is_none() {
                return Err(KernelError::NoActiveSessionRequest);
            }
            let mut response = Self::read_ipc_message(memory, tls_address)?;
            let expected_domain = self.sessions[session_index]
                .active_request
                .as_ref()
                .and_then(|request| request.domain.clone());
            let (copy_handles, copy_offsets, move_handles, move_offsets, returned_domain_objects) = {
                let response_hipc = ipc::HipcMessage::parse(&response)?;
                if !matches!(response_hipc.message_type, 1 | 6)
                    || !response_hipc.map_descriptors.is_empty()
                {
                    return Err(KernelError::InvalidCmifReply);
                }
                let returned_domain_objects = if expected_domain.is_some() {
                    ipc::CmifDomainResponse::parse(response_hipc.raw_data)?.output_objects
                } else {
                    if !response_hipc.raw_data.starts_with(b"SFCO") {
                        return Err(KernelError::InvalidCmifReply);
                    }
                    Vec::new()
                };
                (
                    response_hipc.copy_handles.clone(),
                    response_hipc.copy_handle_offsets.clone(),
                    response_hipc.move_handles.clone(),
                    response_hipc.move_handle_offsets.clone(),
                    returned_domain_objects,
                )
            };
            if expected_domain.is_some() {
                let session = &self.sessions[session_index];
                if !session.domain_enabled {
                    return Err(KernelError::SessionNotInDomain {
                        handle: reply_target,
                    });
                }
                for (index, object_id) in returned_domain_objects.iter().copied().enumerate() {
                    if !session.domain_objects.contains(&object_id)
                        || returned_domain_objects[..index].contains(&object_id)
                    {
                        return Err(KernelError::InvalidDomainObjectId {
                            session_handle: reply_target,
                            object_id,
                        });
                    }
                }
            }
            let mut request = self.sessions[session_index]
                .active_request
                .take()
                .ok_or(KernelError::NoActiveSessionRequest)?;
            if request.client_cancelled {
                self.release_ipc_buffer_mappings(&mut request, memory)?;
            } else {
                let client_thread = request.client_thread;
                if let Some(client_thread) = client_thread {
                    let client_valid = self.threads.get(&client_thread).is_some_and(|client| {
                        client.state == ThreadState::Waiting(WaitReason::Ipc)
                            && client.process_id == request.client_process_id
                            && client.thread_local_region == Some(request.client_tls_address)
                    });
                    if !client_valid {
                        self.sessions[session_index].active_request = Some(request);
                        return Err(KernelError::SessionRemoteClosed);
                    }
                } else if let Some(event) = request.async_event_handle {
                    if !self
                        .events
                        .get(&event)
                        .is_some_and(|entry| entry.owner_process_id == request.client_process_id)
                    {
                        self.sessions[session_index].active_request = Some(request);
                        return Err(KernelError::SessionRemoteClosed);
                    }
                } else {
                    self.sessions[session_index].active_request = Some(request);
                    return Err(KernelError::SessionRemoteClosed);
                }

                let mut buffer_writes = match Self::collect_ipc_buffer_outputs(&request, memory) {
                    Ok(writes) => writes,
                    Err(error) => {
                        self.sessions[session_index].active_request = Some(request);
                        return Err(error);
                    }
                };
                let mut pointer_writes =
                    match Self::collect_ipc_pointer_outputs(&request, &mut response, memory) {
                        Ok(writes) => writes,
                        Err(error) => {
                            self.sessions[session_index].active_request = Some(request);
                            return Err(error);
                        }
                    };
                buffer_writes
                    .try_reserve(pointer_writes.len())
                    .map_err(|_| KernelError::AllocationFailed)?;
                buffer_writes.append(&mut pointer_writes);
                if let Err(error) = self.transfer_ipc_handles(
                    self.current_process_id,
                    request.client_process_id,
                    &mut response,
                    IpcHandleTransfer {
                        copy_handles: &copy_handles,
                        copy_offsets: &copy_offsets,
                        move_handles: &move_handles,
                        move_offsets: &move_offsets,
                    },
                ) {
                    self.sessions[session_index].active_request = Some(request);
                    return Err(error);
                }
                if let Err(error) = self.release_ipc_buffer_mappings(&mut request, memory) {
                    self.sessions[session_index].active_request = Some(request);
                    return Err(error);
                }

                if let Some(client_thread) = client_thread {
                    let client = self.threads.get_mut(&client_thread).ok_or(
                        KernelError::InvalidThreadHandle {
                            handle: client_thread.raw(),
                        },
                    )?;
                    client.pending_ipc_response = Some(PendingIpcResponse {
                        request_id: request.id,
                        message_address: request.client_buffer_address,
                        message: response,
                        buffer_writes,
                        svc_result: RESULT_SUCCESS,
                    });
                    self.wake_thread(client_thread)?;
                } else {
                    let event = request
                        .async_event_handle
                        .ok_or(KernelError::SessionRemoteClosed)?;
                    self.pending_async_ipc_responses
                        .try_reserve(1)
                        .map_err(|_| KernelError::AllocationFailed)?;
                    self.pending_async_ipc_responses
                        .push(PendingAsyncIpcResponse {
                            client_process_id: request.client_process_id,
                            message_address: request.client_buffer_address,
                            message: response,
                            buffer_writes,
                            event_handle: event,
                        });
                    self.signal_event_internal(event)?;
                }
            }
        }

        for (index, handle) in handles.iter().copied().enumerate() {
            if let Some(session_index) = self.sessions.iter().position(|session| {
                session.server_process_id == self.current_process_id
                    && session.server_handle == handle
                    && session.server_open
                    && !session.pending_requests.is_empty()
            }) {
                let mut request = self.sessions[session_index]
                    .pending_requests
                    .pop_front()
                    .ok_or(KernelError::AllocationFailed)?;
                if let Err(error) = Self::deliver_ipc_request_to_server(
                    &mut request,
                    &server_receive_list,
                    tls_address,
                    index_address,
                    index,
                    memory,
                ) {
                    self.sessions[session_index]
                        .pending_requests
                        .push_front(request);
                    return Err(error);
                }
                self.sessions[session_index].active_request = Some(request);
                cpu.set_register(0, u64::from(RESULT_SUCCESS))?;
                return Ok(SvcAction::Returned);
            }
            if let Some(port) = self.ports.iter().find(|port| {
                port.owner_process_id == self.current_process_id
                    && port.server_handle == handle
                    && !port.pending_sessions.is_empty()
            }) {
                let _ = port.id;
                memory.write_u32(index_address, index as u32)?;
                cpu.set_register(0, u64::from(RESULT_SUCCESS))?;
                return Ok(SvcAction::Returned);
            }
        }

        if timeout_ns == 0 {
            cpu.set_register(0, u64::from(RESULT_TIMEOUT))?;
            return Ok(SvcAction::Returned);
        }

        let mut stored_handles = Vec::new();
        stored_handles
            .try_reserve_exact(handles.len())
            .map_err(|_| KernelError::AllocationFailed)?;
        stored_handles.extend_from_slice(handles);
        let deadline = if timeout_ns == -1 {
            None
        } else {
            Some(
                self.clock_ns
                    .checked_add(timeout_ns as u64)
                    .ok_or(KernelError::InvalidWaitTimeout { timeout_ns })?,
            )
        };
        let thread =
            self.threads
                .get_mut(&server_thread)
                .ok_or(KernelError::InvalidThreadHandle {
                    handle: server_thread.raw(),
                })?;
        thread.pending_ipc_wait = Some(PendingIpcWait {
            handles: stored_handles,
            tls_address,
            index_address,
            receive_list: server_receive_list,
        });
        thread.state = ThreadState::Waiting(WaitReason::Ipc);
        thread.wake_deadline_ns = deadline;
        self.current_thread = None;
        self.schedule_next()?;
        Ok(SvcAction::Reschedule)
    }

    fn close_port_handle(&mut self, raw_handle: u32) -> Result<(), KernelError> {
        let index = self
            .ports
            .iter()
            .position(|port| {
                port.owner_process_id == self.current_process_id
                    && ((port.server_handle == raw_handle && port.server_open)
                        || (port.client_handle == Some(raw_handle) && port.client_open))
            })
            .ok_or(KernelError::InvalidPortHandle { handle: raw_handle })?;
        if self.ports[index].server_handle == raw_handle {
            self.ports[index].server_open = false;
            self.ports[index].pending_sessions.clear();
        } else {
            self.ports[index].client_open = false;
        }
        if !self.ports[index].server_open
            && !self.ports[index].client_open
            && self.ports[index].sessions.is_empty()
        {
            self.ports.remove(index);
        }
        Ok(())
    }

    /// Converts a server-side session endpoint into CMIF domain mode.
    ///
    /// Object ID 1 is reserved for the root service object. Repeated conversion
    /// returns the existing root object ID.
    pub fn convert_session_to_domain(&mut self, server_handle: u32) -> Result<u32, KernelError> {
        self.convert_session_to_domain_for_process(self.current_process_id, server_handle)
    }

    fn convert_session_to_domain_for_process(
        &mut self,
        server_process_id: ProcessId,
        server_handle: u32,
    ) -> Result<u32, KernelError> {
        let index = self
            .sessions
            .iter()
            .position(|session| {
                session.server_process_id == server_process_id
                    && session.server_handle == server_handle
                    && session.server_open
            })
            .ok_or(KernelError::InvalidSessionHandle {
                handle: server_handle,
            })?;
        if self.sessions[index].domain_enabled {
            return Ok(1);
        }
        self.sessions[index]
            .domain_objects
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        self.sessions[index].domain_objects.push(1);
        self.sessions[index].next_domain_object_id = 2;
        self.sessions[index].domain_enabled = true;
        Ok(1)
    }

    /// Allocates a new live domain object ID in a server-side session.
    pub fn register_domain_object(&mut self, server_handle: u32) -> Result<u32, KernelError> {
        let index = self
            .sessions
            .iter()
            .position(|session| {
                session.server_process_id == self.current_process_id
                    && session.server_handle == server_handle
                    && session.server_open
            })
            .ok_or(KernelError::InvalidSessionHandle {
                handle: server_handle,
            })?;
        if !self.sessions[index].domain_enabled {
            return Err(KernelError::SessionNotInDomain {
                handle: server_handle,
            });
        }
        let id = self.sessions[index].next_domain_object_id;
        if id == 0 {
            return Err(KernelError::AllocationFailed);
        }
        let next_id = id.checked_add(1).ok_or(KernelError::AllocationFailed)?;
        self.sessions[index]
            .domain_objects
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        self.sessions[index].domain_objects.push(id);
        self.sessions[index].next_domain_object_id = next_id;
        Ok(id)
    }

    /// Releases a live domain object from a server-side session.
    ///
    /// Releasing the root object exits domain mode and invalidates all remaining
    /// object IDs belonging to that session.
    pub fn release_domain_object(
        &mut self,
        server_handle: u32,
        object_id: u32,
    ) -> Result<(), KernelError> {
        self.release_domain_object_for_process(self.current_process_id, server_handle, object_id)
    }

    fn release_domain_object_for_process(
        &mut self,
        server_process_id: ProcessId,
        server_handle: u32,
        object_id: u32,
    ) -> Result<(), KernelError> {
        let index = self
            .sessions
            .iter()
            .position(|session| {
                session.server_process_id == server_process_id
                    && session.server_handle == server_handle
                    && session.server_open
            })
            .ok_or(KernelError::InvalidSessionHandle {
                handle: server_handle,
            })?;
        if !self.sessions[index].domain_enabled
            || !self.sessions[index].domain_objects.contains(&object_id)
        {
            return Err(KernelError::InvalidDomainObjectId {
                session_handle: server_handle,
                object_id,
            });
        }
        if object_id == 1 {
            self.sessions[index].domain_objects.clear();
            self.sessions[index].domain_enabled = false;
            self.sessions[index].next_domain_object_id = 1;
        } else {
            self.sessions[index]
                .domain_objects
                .retain(|registered| *registered != object_id);
        }
        Ok(())
    }

    fn encode_cmif_manager_domain_reply(object_id: u32) -> Result<Vec<u8>, KernelError> {
        let mut message = Vec::new();
        message
            .try_reserve_exact(ipc::HIPC_MESSAGE_BUFFER_SIZE)
            .map_err(|_| KernelError::AllocationFailed)?;
        message.resize(ipc::HIPC_MESSAGE_BUFFER_SIZE, 0);
        message[0..4].copy_from_slice(&1_u32.to_le_bytes());
        message[4..8].copy_from_slice(&5_u32.to_le_bytes());
        message[16..32].copy_from_slice(&ipc::encode_cmif_reply_header(1, RESULT_SUCCESS, 0));
        message[32..36].copy_from_slice(&object_id.to_le_bytes());
        Ok(message)
    }

    fn encode_cmif_domain_release_reply() -> Result<Vec<u8>, KernelError> {
        let mut message = Vec::new();
        message
            .try_reserve_exact(ipc::HIPC_MESSAGE_BUFFER_SIZE)
            .map_err(|_| KernelError::AllocationFailed)?;
        message.resize(ipc::HIPC_MESSAGE_BUFFER_SIZE, 0);
        message[0..4].copy_from_slice(&1_u32.to_le_bytes());
        message[4..8].copy_from_slice(&8_u32.to_le_bytes());
        message[16..32].copy_from_slice(&ipc::encode_cmif_domain_reply_header(0));
        message[32..48].copy_from_slice(&ipc::encode_cmif_reply_header(1, RESULT_SUCCESS, 0));
        Ok(message)
    }

    /// Returns whether an object ID is live in a session owned by the caller.
    pub fn domain_object_exists(&self, server_handle: u32, object_id: u32) -> bool {
        self.sessions.iter().any(|session| {
            session.server_process_id == self.current_process_id
                && session.server_handle == server_handle
                && session.server_open
                && session.domain_enabled
                && session.domain_objects.contains(&object_id)
        })
    }

    /// Returns the light-session flag and name for a session endpoint in the current process.
    pub fn session_info(&self, raw_handle: u32) -> Option<(bool, u64)> {
        self.sessions
            .iter()
            .find(|session| {
                (session.server_process_id == self.current_process_id
                    && session.server_handle == raw_handle
                    && session.server_open)
                    || (session.client_process_id == self.current_process_id
                        && session.client_handle == raw_handle
                        && session.client_open)
            })
            .map(|session| (session.is_light, session.name))
    }

    fn encode_ipc_failure_message(result_code: u32) -> Result<Vec<u8>, KernelError> {
        let mut message = Vec::new();
        message
            .try_reserve_exact(ipc::HIPC_MESSAGE_BUFFER_SIZE)
            .map_err(|_| KernelError::AllocationFailed)?;
        message.resize(ipc::HIPC_MESSAGE_BUFFER_SIZE, 0);
        message[0..4].copy_from_slice(&1_u32.to_le_bytes());
        message[4..8].copy_from_slice(&4_u32.to_le_bytes());
        message[16..20].copy_from_slice(b"SFCO");
        message[20..22].copy_from_slice(&1_u16.to_le_bytes());
        message[24..28].copy_from_slice(&result_code.to_le_bytes());
        Ok(message)
    }

    fn queue_ipc_failure_response(
        &mut self,
        request: &KernelIpcRequest,
        result_code: u32,
    ) -> Result<(), KernelError> {
        let message = Self::encode_ipc_failure_message(result_code)?;
        if let Some(client_thread) = request.client_thread {
            let waiting = self.threads.get(&client_thread).is_some_and(|thread| {
                thread.state == ThreadState::Waiting(WaitReason::Ipc)
                    && thread.process_id == request.client_process_id
            });
            if waiting {
                let thread = self.threads.get_mut(&client_thread).ok_or(
                    KernelError::InvalidThreadHandle {
                        handle: client_thread.raw(),
                    },
                )?;
                thread.pending_ipc_response = Some(PendingIpcResponse {
                    request_id: request.id,
                    message_address: request.client_buffer_address,
                    message,
                    buffer_writes: Vec::new(),
                    svc_result: result_code,
                });
                self.wake_thread(client_thread)?;
            }
        } else if let Some(event_handle) = request.async_event_handle {
            self.pending_async_ipc_responses
                .try_reserve(1)
                .map_err(|_| KernelError::AllocationFailed)?;
            self.pending_async_ipc_responses
                .push(PendingAsyncIpcResponse {
                    client_process_id: request.client_process_id,
                    message_address: request.client_buffer_address,
                    message,
                    buffer_writes: Vec::new(),
                    event_handle,
                });
            self.signal_event_internal(event_handle)?;
        }
        Ok(())
    }

    fn close_session_handle(
        &mut self,
        raw_handle: u32,
        memory: Option<&mut GuestMemory>,
    ) -> Result<(), KernelError> {
        let index = self
            .sessions
            .iter()
            .position(|session| {
                (session.server_process_id == self.current_process_id
                    && session.server_handle == raw_handle
                    && session.server_open)
                    || (session.client_process_id == self.current_process_id
                        && session.client_handle == raw_handle
                        && session.client_open)
            })
            .ok_or(KernelError::InvalidSessionHandle { handle: raw_handle })?;
        let is_server = self.sessions[index].server_process_id == self.current_process_id
            && self.sessions[index].server_handle == raw_handle;

        // Closing the server endpoint must release any server-side temporary
        // mappings before it can remove the active request from the session.
        if is_server
            && memory.is_none()
            && self.sessions[index]
                .active_request
                .as_ref()
                .is_some_and(|request| {
                    request
                        .map_buffers
                        .iter()
                        .any(|buffer| buffer.server_base.is_some())
                })
        {
            return Err(KernelError::MemoryUnavailable);
        }

        let session_id = self.sessions[index].id;
        if is_server {
            self.sessions[index].server_open = false;
        } else {
            self.sessions[index].client_open = false;
        }

        let pending = std::mem::take(&mut self.sessions[index].pending_requests);
        for mut request in pending {
            if request.ipc_charge_bytes != 0 {
                self.release_process_memory(
                    request.server_process_id,
                    ProcessMemoryClass::Ipc,
                    request.ipc_charge_bytes,
                )?;
                request.ipc_charge_bytes = 0;
            }
            self.queue_ipc_failure_response(&request, RESULT_INVALID_STATE)?;
        }

        if is_server {
            if let Some(mut request) = self.sessions[index].active_request.take() {
                if let Some(server_memory) = memory {
                    self.release_ipc_buffer_mappings(&mut request, server_memory)?;
                } else if request.ipc_charge_bytes != 0 {
                    self.release_process_memory(
                        request.server_process_id,
                        ProcessMemoryClass::Ipc,
                        request.ipc_charge_bytes,
                    )?;
                    request.ipc_charge_bytes = 0;
                }
                if !request.client_cancelled {
                    self.queue_ipc_failure_response(&request, RESULT_INVALID_STATE)?;
                }
            }
        } else {
            let cancelled_request = match self.sessions[index].active_request.as_mut() {
                Some(request) if !request.client_cancelled => {
                    request.client_cancelled = true;
                    Some(request.clone())
                }
                _ => None,
            };
            if let Some(request) = cancelled_request.as_ref() {
                self.queue_ipc_failure_response(request, RESULT_INVALID_STATE)?;
            }
        }

        if !self.sessions[index].server_open
            && !self.sessions[index].client_open
            && self.sessions[index].pending_requests.is_empty()
            && self.sessions[index].active_request.is_none()
        {
            let owner = self.sessions[index].owner_process_id;
            self.adjust_process_resource_limit(owner, LimitableResource::SessionCountMax, -1)?;
            if let Some(port_id) = self.sessions[index].port_id
                && let Some(port) = self.ports.iter_mut().find(|port| port.id == port_id)
            {
                port.sessions.retain(|id| *id != session_id);
                port.pending_sessions.retain(|id| *id != session_id);
            }
            self.sessions.remove(index);
        }
        Ok(())
    }

    fn complete_pending_ipc(
        &mut self,
        cpu: &mut Aarch64Cpu,
        memory: &mut GuestMemory,
    ) -> Result<(), KernelError> {
        let Some(handle) = self.current_thread else {
            return Ok(());
        };
        let (incoming, response, wait, process_id) = {
            let thread = self
                .threads
                .get_mut(&handle)
                .ok_or(KernelError::InvalidThreadHandle {
                    handle: handle.raw(),
                })?;
            (
                thread.pending_ipc_incoming.take(),
                thread.pending_ipc_response.take(),
                thread.pending_ipc_wait.take(),
                thread.process_id,
            )
        };

        if let Some((request_id, index)) = incoming {
            let wait = wait.ok_or(KernelError::ThreadLocalRegionUnavailable)?;
            if request_id == 0 {
                memory.write_u32(wait.index_address, index as u32)?;
            } else {
                let session_index = self
                    .sessions
                    .iter()
                    .position(|session| {
                        session
                            .active_request
                            .as_ref()
                            .is_some_and(|request| request.id == request_id)
                    })
                    .ok_or(KernelError::NoActiveSessionRequest)?;
                let mut request = self.sessions[session_index]
                    .active_request
                    .take()
                    .ok_or(KernelError::NoActiveSessionRequest)?;
                let delivery_result = Self::deliver_ipc_request_to_server(
                    &mut request,
                    &wait.receive_list,
                    wait.tls_address,
                    wait.index_address,
                    usize::try_from(index).map_err(|_| KernelError::AllocationFailed)?,
                    memory,
                );
                if let Err(error) = delivery_result {
                    if let Some(thread) = self.threads.get_mut(&handle) {
                        thread.pending_ipc_incoming = Some((request_id, index));
                        thread.pending_ipc_wait = Some(wait);
                    }
                    self.sessions[session_index].active_request = Some(request);
                    return Err(error);
                }
                self.sessions[session_index].active_request = Some(request);
            }
            cpu.set_register(0, u64::from(RESULT_SUCCESS))?;
        } else if let Some(response) = response {
            let write_result = (|| -> Result<(), KernelError> {
                memory.write(response.message_address, &response.message)?;
                for buffer in &response.buffer_writes {
                    memory.write(buffer.client_address, &buffer.bytes)?;
                }
                Ok(())
            })();
            if let Err(error) = write_result {
                if let Some(thread) = self.threads.get_mut(&handle) {
                    thread.pending_ipc_response = Some(response);
                }
                return Err(error);
            }
            let _completed_request_id = response.request_id;
            cpu.set_register(0, u64::from(response.svc_result))?;
        }

        self.flush_async_ipc_responses_for_process(process_id, memory)?;

        let pending_result = self
            .threads
            .get_mut(&handle)
            .and_then(|thread| thread.pending_svc_result.take());
        if let Some((result, index)) = pending_result {
            cpu.set_register(0, u64::from(result))?;
            if result == RESULT_SUCCESS {
                cpu.set_register(1, index)?;
            }
        }
        Ok(())
    }

    fn flush_async_ipc_responses_for_process(
        &mut self,
        process_id: ProcessId,
        memory: &mut GuestMemory,
    ) -> Result<(), KernelError> {
        while let Some(index) = self
            .pending_async_ipc_responses
            .iter()
            .position(|response| response.client_process_id == process_id)
        {
            let response = self.pending_async_ipc_responses.remove(index);
            let result = (|| -> Result<(), KernelError> {
                memory.write(response.message_address, &response.message)?;
                for buffer in &response.buffer_writes {
                    memory.write(buffer.client_address, &buffer.bytes)?;
                }
                Ok(())
            })();
            if let Err(error) = result {
                self.pending_async_ipc_responses.insert(index, response);
                return Err(error);
            }
            let _completion_event = response.event_handle;
        }
        Ok(())
    }

    fn canonical_event_handle(&self, handle: EventHandle) -> Option<EventHandle> {
        if self.events.contains_key(&handle) {
            return Some(handle);
        }
        self.event_handle_aliases
            .get(&handle)
            .copied()
            .filter(|root| self.events.contains_key(root))
    }

    fn duplicate_event_handle(
        &mut self,
        source_process: ProcessId,
        destination_process: ProcessId,
        handle: EventHandle,
    ) -> Result<EventHandle, KernelError> {
        if self.event_handle_owners.get(&handle) != Some(&source_process) {
            return Err(KernelError::InvalidEventHandle {
                handle: handle.raw(),
            });
        }
        let canonical =
            self.canonical_event_handle(handle)
                .ok_or(KernelError::InvalidEventHandle {
                    handle: handle.raw(),
                })?;
        self.process(destination_process)?;
        let duplicate = EventHandle(self.allocate_handle()?);
        self.event_handle_aliases.insert(duplicate, canonical);
        self.event_handle_owners
            .insert(duplicate, destination_process);
        Ok(duplicate)
    }

    fn event_handle_is_in_use(&self, handle: EventHandle) -> bool {
        self.threads.values().any(|thread| {
            thread
                .pending_wait
                .as_ref()
                .is_some_and(|wait| wait.handles.contains(&handle.raw()))
        }) || self
            .pending_async_ipc_responses
            .iter()
            .any(|response| response.event_handle == handle)
            || self.sessions.iter().any(|session| {
                session
                    .active_request
                    .as_ref()
                    .is_some_and(|request| request.async_event_handle == Some(handle))
                    || session
                        .pending_requests
                        .iter()
                        .any(|request| request.async_event_handle == Some(handle))
            })
    }

    fn close_event_handle_for_process(
        &mut self,
        process_id: ProcessId,
        handle: EventHandle,
    ) -> Result<(), KernelError> {
        if self.event_handle_owners.get(&handle) != Some(&process_id) {
            return Err(KernelError::InvalidEventHandle {
                handle: handle.raw(),
            });
        }
        let canonical =
            self.canonical_event_handle(handle)
                .ok_or(KernelError::InvalidEventHandle {
                    handle: handle.raw(),
                })?;
        if self.event_handle_is_in_use(handle) {
            return Err(KernelError::EventHandleBusy {
                handle: handle.raw(),
            });
        }
        let owner = self
            .events
            .get(&canonical)
            .map(|event| event.owner_process_id)
            .ok_or(KernelError::InvalidEventHandle {
                handle: handle.raw(),
            })?;
        self.event_handle_owners.remove(&handle);
        self.event_handle_aliases.remove(&handle);

        let another_handle_exists = self
            .event_handle_owners
            .keys()
            .any(|other| self.canonical_event_handle(*other) == Some(canonical));
        if !another_handle_exists {
            self.events.remove(&canonical);
            self.event_handle_aliases
                .retain(|_, target| *target != canonical);
            self.adjust_process_resource_limit(owner, LimitableResource::EventCountMax, -1)?;
        }
        Ok(())
    }

    fn signal_event_internal(&mut self, handle: EventHandle) -> Result<(), KernelError> {
        let canonical =
            self.canonical_event_handle(handle)
                .ok_or(KernelError::InvalidEventHandle {
                    handle: handle.raw(),
                })?;
        let waking = self
            .events
            .get_mut(&canonical)
            .ok_or(KernelError::InvalidEventHandle {
                handle: handle.raw(),
            })?
            .signal()?;
        for thread in waking {
            self.complete_wait_for_signal(thread, handle.raw())?;
        }
        Ok(())
    }

    /// Creates an event object and returns its guest-visible handle.
    pub fn create_event(&mut self, mode: EventResetMode) -> Result<EventHandle, KernelError> {
        let owner_process_id = self.current_process_id;
        let raw = self.allocate_handle()?;
        self.adjust_process_resource_limit(owner_process_id, LimitableResource::EventCountMax, 1)?;
        let handle = EventHandle(raw);
        self.events
            .insert(handle, KernelEvent::new_for_process(mode, owner_process_id));
        self.event_handle_owners.insert(handle, owner_process_id);
        Ok(handle)
    }

    /// Returns a shared-memory object through the current process's handle table.
    pub fn shared_memory(&self, handle: MemoryHandle) -> Option<&SharedMemory> {
        let object = self
            .process_handle_entry(self.current_process_id, handle, MemoryHandleRights::MAP)
            .ok()?;
        let ProcessMemoryObject::Shared(id) = object else {
            return None;
        };
        self.shared_memories
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| &entry.memory)
    }

    /// Returns a transfer-memory object through the current process's handle table.
    pub fn transfer_memory(&self, handle: MemoryHandle) -> Option<&TransferMemory> {
        let object = self
            .process_handle_entry(self.current_process_id, handle, MemoryHandleRights::MAP)
            .ok()?;
        let ProcessMemoryObject::Transfer(id) = object else {
            return None;
        };
        self.transfer_memories
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| &entry.memory)
    }

    /// Signals an event owned by the current process and wakes eligible waiters.
    pub fn signal_event(&mut self, handle: EventHandle) -> Result<(), KernelError> {
        if self.event_handle_owners.get(&handle) != Some(&self.current_process_id) {
            return Err(KernelError::InvalidEventHandle {
                handle: handle.raw(),
            });
        }
        self.signal_event_internal(handle)
    }

    /// Clears an event owned by the current process.
    pub fn clear_event(&mut self, handle: EventHandle) -> Result<(), KernelError> {
        if self.event_handle_owners.get(&handle) != Some(&self.current_process_id) {
            return Err(KernelError::InvalidEventHandle {
                handle: handle.raw(),
            });
        }
        let canonical =
            self.canonical_event_handle(handle)
                .ok_or(KernelError::InvalidEventHandle {
                    handle: handle.raw(),
                })?;
        self.events
            .get_mut(&canonical)
            .ok_or(KernelError::InvalidEventHandle {
                handle: handle.raw(),
            })?
            .clear();
        Ok(())
    }

    /// Returns the current process heap base and size.
    pub fn heap(&self) -> (u64, u64) {
        self.process(self.current_process_id)
            .map(|process| (process.heap_base, process.heap_size))
            .unwrap_or((DEFAULT_HEAP_BASE, 0))
    }

    fn set_heap_size(&mut self, memory: &mut GuestMemory, requested: u64) -> u32 {
        if requested > MAX_HEAP_SIZE || !requested.is_multiple_of(HEAP_ALIGNMENT) {
            return RESULT_INVALID_SIZE;
        }
        let process_id = self.current_process_id;
        let Some(process_index) = self
            .processes
            .iter()
            .position(|process| process.id == process_id)
        else {
            return RESULT_INVALID_MEMORY_STATE;
        };
        let Some(heap_region) = memory.layout().heap_region else {
            return RESULT_INVALID_MEMORY_STATE;
        };
        let heap_base = heap_region.base_address;
        let old_size = self.processes[process_index].heap_size;
        let Some(end) = heap_base.checked_add(requested) else {
            return RESULT_INVALID_SIZE;
        };
        if end > memory.guest_size() || !heap_region.contains(heap_base, requested) {
            return RESULT_INVALID_MEMORY_STATE;
        }
        let process = &self.processes[process_index];
        let pool = process.memory_pool;
        let requested_usage = process
            .memory_usage_bytes()
            .checked_sub(old_size)
            .and_then(|value| value.checked_add(requested));
        let Some(requested_usage) = requested_usage else {
            return RESULT_INVALID_MEMORY_STATE;
        };
        if requested_usage > process.memory_limit_bytes {
            return RESULT_INVALID_MEMORY_STATE;
        }
        let old_length = match usize::try_from(old_size) {
            Ok(value) => value,
            Err(_) => return RESULT_INVALID_MEMORY_STATE,
        };
        let new_length = match usize::try_from(requested) {
            Ok(value) => value,
            Err(_) => return RESULT_INVALID_SIZE,
        };
        let growth = requested.saturating_sub(old_size);
        let shrink = old_size.saturating_sub(requested);
        if growth != 0 {
            if self
                .adjust_process_resource_limit(
                    process_id,
                    LimitableResource::PhysicalMemoryMax,
                    i64::try_from(growth).unwrap_or(i64::MAX),
                )
                .is_err()
            {
                return RESULT_INVALID_MEMORY_STATE;
            }
            if self.memory_pools.reserve(pool, growth).is_err() {
                let _ = self.adjust_process_resource_limit(
                    process_id,
                    LimitableResource::PhysicalMemoryMax,
                    -i64::try_from(growth).unwrap_or(i64::MAX),
                );
                return RESULT_INVALID_MEMORY_STATE;
            }
        }
        if let Err(error) =
            memory.resize_memory_state(heap_base, old_length, new_length, MEMORY_STATE_HEAP)
        {
            if growth != 0
                && (self.memory_pools.release(pool, growth).is_err()
                    || self
                        .adjust_process_resource_limit(
                            process_id,
                            LimitableResource::PhysicalMemoryMax,
                            -i64::try_from(growth).unwrap_or(i64::MAX),
                        )
                        .is_err())
            {
                return 0xCE01;
            }
            return Self::memory_result_code(&error);
        }
        self.processes[process_index].heap_base = heap_base;
        self.processes[process_index].heap_size = requested;
        if shrink != 0
            && (self.memory_pools.release(pool, shrink).is_err()
                || self
                    .adjust_process_resource_limit(
                        process_id,
                        LimitableResource::PhysicalMemoryMax,
                        -i64::try_from(shrink).unwrap_or(i64::MAX),
                    )
                    .is_err())
        {
            return 0xCE01;
        }
        RESULT_SUCCESS
    }

    fn memory_result_code(error: &MemoryError) -> u32 {
        match error {
            MemoryError::OutOfBounds { .. } | MemoryError::PermissionDenied { .. } => {
                RESULT_INVALID_ADDRESS
            }
            MemoryError::UnalignedAddress { .. } => 0xCC01,
            MemoryError::InvalidAlignment { .. } | MemoryError::InvalidGuestSize { .. } => {
                RESULT_INVALID_SIZE
            }
            MemoryError::AllocationFailed => 0xCE01,
            MemoryError::UnbackedPage { .. }
            | MemoryError::MappingConflict { .. }
            | MemoryError::OverlappingMapping { .. }
            | MemoryError::InvalidMemoryState { .. } => RESULT_INVALID_MEMORY_STATE,
            MemoryError::InvalidPermission { .. } => 0xD801,
            _ => RESULT_INVALID_MEMORY_STATE,
        }
    }

    fn query_memory(
        &self,
        address: u64,
        memory: &GuestMemory,
    ) -> Result<([u8; 0x28], [u8; 4]), MemoryError> {
        let region = memory.query_region(address)?;
        let memory_type = region.memory_state & 0xFF;
        let mut info = [0_u8; 0x28];
        info[0..8].copy_from_slice(&region.base_address.to_le_bytes());
        info[8..16].copy_from_slice(&region.size.to_le_bytes());
        info[16..20].copy_from_slice(&memory_type.to_le_bytes());
        info[20..24].copy_from_slice(&region.attributes.to_le_bytes());
        info[24..28].copy_from_slice(&u32::from(region.permissions.bits()).to_le_bytes());
        // PageInfo currently has no physical-page/PTE flags in this sparse model.
        Ok((info, [0; 4]))
    }

    /// Executes one guest instruction and routes SVC traps through the Horizon dispatcher.
    ///
    /// A completed synchronization wait is written into the CPU's X0/X1
    /// return registers when the waiting thread is scheduled again.
    pub fn step_guest(
        &mut self,
        cpu: &mut Aarch64Cpu,
        memory: &mut GuestMemory,
    ) -> Result<SvcAction, KernelError> {
        self.complete_pending_ipc(cpu, memory)?;
        match cpu.step(memory)? {
            StepOutcome::Executed => Ok(SvcAction::Returned),
            StepOutcome::SupervisorCall { immediate, .. } => {
                self.dispatch_svc_with_memory(immediate, cpu, memory)
            }
        }
    }

    /// Dispatches a syscall that does not require guest-memory access.
    pub fn dispatch_svc(
        &mut self,
        immediate: u16,
        cpu: &mut Aarch64Cpu,
    ) -> Result<SvcAction, KernelError> {
        self.dispatch_svc_inner(immediate, cpu, None)
    }

    /// Dispatches a syscall with access to the current guest address space.
    pub fn dispatch_svc_with_memory(
        &mut self,
        immediate: u16,
        cpu: &mut Aarch64Cpu,
        memory: &mut GuestMemory,
    ) -> Result<SvcAction, KernelError> {
        Self::validate_memory_owner(self.current_process_id, memory)?;
        self.dispatch_svc_inner(immediate, cpu, Some(memory))
    }

    /// Dispatches an SVC in an explicit process context and restores the prior context afterwards.
    pub fn dispatch_svc_for_process(
        &mut self,
        process_id: ProcessId,
        immediate: u16,
        cpu: &mut Aarch64Cpu,
    ) -> Result<SvcAction, KernelError> {
        self.process(process_id)?;
        let previous = self.current_process_id;
        self.current_process_id = process_id;
        let result = self.dispatch_svc_inner(immediate, cpu, None);
        self.current_process_id = previous;
        result
    }

    /// Dispatches a memory SVC in an explicit process/address-space context.
    pub fn dispatch_svc_with_memory_for_process(
        &mut self,
        process_id: ProcessId,
        immediate: u16,
        cpu: &mut Aarch64Cpu,
        memory: &mut GuestMemory,
    ) -> Result<SvcAction, KernelError> {
        self.process(process_id)?;
        Self::validate_memory_owner(process_id, memory)?;
        let previous = self.current_process_id;
        self.current_process_id = process_id;
        let result = self.dispatch_svc_inner(immediate, cpu, Some(memory));
        self.current_process_id = previous;
        result
    }

    fn dispatch_svc_inner(
        &mut self,
        immediate: u16,
        cpu: &mut Aarch64Cpu,
        mut memory: Option<&mut GuestMemory>,
    ) -> Result<SvcAction, KernelError> {
        match immediate {
            SVC_CONNECT_TO_NAMED_PORT => {
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let output = cpu.register(0).unwrap_or_default();
                let name =
                    Self::read_guest_c_string(memory, cpu.register(1).unwrap_or_default(), 0x80);
                let result = match name.and_then(|name| self.connect_to_named_port(&name)) {
                    Ok(handle) => {
                        memory.write_u32(output, handle)?;
                        RESULT_SUCCESS
                    }
                    Err(KernelError::NamedPortAccessDenied { .. }) => RESULT_INVALID_STATE,
                    Err(_) => RESULT_INVALID_HANDLE,
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_SEND_SYNC_REQUEST => {
                let handle = cpu.register(0).unwrap_or_default() as u32;
                match memory.as_deref_mut() {
                    Some(memory) => match self.send_sync_request(handle, cpu, memory) {
                        Ok(action) => Ok(action),
                        Err(KernelError::InvalidSessionHandle { .. }) => {
                            cpu.set_register(0, u64::from(RESULT_INVALID_HANDLE))?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::SessionNotInDomain { .. }) => {
                            cpu.set_register(0, u64::from(RESULT_INVALID_STATE))?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::InvalidDomainObjectId { .. }) => {
                            cpu.set_register(0, u64::from(RESULT_INVALID_HANDLE))?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::SessionRemoteClosed) => {
                            cpu.set_register(0, u64::from(RESULT_INVALID_STATE))?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::IpcFormat(_))
                        | Err(KernelError::UnsupportedIpcDescriptors)
                        | Err(KernelError::UnsupportedIpcHandles) => {
                            cpu.set_register(0, u64::from(RESULT_INVALID_SIZE))?;
                            Ok(SvcAction::Returned)
                        }
                        Err(error) => Err(error),
                    },
                    None => Err(KernelError::MemoryUnavailable),
                }
            }
            SVC_SEND_SYNC_REQUEST_WITH_USER_BUFFER => {
                let address = cpu.register(0).unwrap_or_default();
                let size = cpu.register(1).unwrap_or_default();
                let handle = cpu.register(2).unwrap_or_default() as u32;
                match memory.as_deref_mut() {
                    Some(memory) => match self
                        .send_sync_request_with_user_buffer(address, size, handle, cpu, memory)
                    {
                        Ok(action) => Ok(action),
                        Err(KernelError::InvalidIpcUserBufferAddress { .. }) => {
                            cpu.set_register(0, 0xCC01)?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::InvalidIpcUserBufferSize { .. }) => {
                            cpu.set_register(0, 0xCA01)?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::InvalidSessionHandle { .. }) => {
                            cpu.set_register(0, u64::from(RESULT_INVALID_HANDLE))?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::SessionNotInDomain { .. }) => {
                            cpu.set_register(0, u64::from(RESULT_INVALID_STATE))?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::InvalidDomainObjectId { .. }) => {
                            cpu.set_register(0, u64::from(RESULT_INVALID_HANDLE))?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::SessionRemoteClosed) => {
                            cpu.set_register(0, u64::from(RESULT_INVALID_STATE))?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::IpcFormat(_))
                        | Err(KernelError::UnsupportedIpcDescriptors)
                        | Err(KernelError::UnsupportedIpcHandles) => {
                            cpu.set_register(0, 0xCE01)?;
                            Ok(SvcAction::Returned)
                        }
                        Err(error) => Err(error),
                    },
                    None => Err(KernelError::MemoryUnavailable),
                }
            }
            SVC_SEND_ASYNC_REQUEST_WITH_USER_BUFFER => {
                let address = cpu.register(1).unwrap_or_default();
                let size = cpu.register(2).unwrap_or_default();
                let handle = cpu.register(3).unwrap_or_default() as u32;
                match memory.as_deref_mut() {
                    Some(memory) => match self
                        .send_async_request_with_user_buffer(address, size, handle, cpu, memory)
                    {
                        Ok((action, event)) => {
                            cpu.set_register(0, u64::from(RESULT_SUCCESS))?;
                            cpu.set_register(1, u64::from(event.raw()))?;
                            Ok(action)
                        }
                        Err(KernelError::InvalidIpcUserBufferAddress { .. }) => {
                            cpu.set_register(0, 0xCC01)?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::InvalidIpcUserBufferSize { .. }) => {
                            cpu.set_register(0, 0xCA01)?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::InvalidSessionHandle { .. }) => {
                            cpu.set_register(0, u64::from(RESULT_INVALID_HANDLE))?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::SessionNotInDomain { .. }) => {
                            cpu.set_register(0, u64::from(RESULT_INVALID_STATE))?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::InvalidDomainObjectId { .. }) => {
                            cpu.set_register(0, u64::from(RESULT_INVALID_HANDLE))?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::SessionRemoteClosed) => {
                            cpu.set_register(0, u64::from(RESULT_INVALID_STATE))?;
                            Ok(SvcAction::Returned)
                        }
                        Err(KernelError::IpcFormat(_))
                        | Err(KernelError::UnsupportedIpcDescriptors)
                        | Err(KernelError::UnsupportedIpcHandles) => {
                            cpu.set_register(0, 0xCE01)?;
                            Ok(SvcAction::Returned)
                        }
                        Err(error) => Err(error),
                    },
                    None => Err(KernelError::MemoryUnavailable),
                }
            }
            SVC_CREATE_PORT => {
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let server_out = cpu.register(0).unwrap_or_default();
                let client_out = cpu.register(1).unwrap_or_default();
                let max_sessions = cpu.register(2).unwrap_or_default() as usize;
                let raw_light = cpu.register(3).unwrap_or_default();
                let name_address = cpu.register(4).unwrap_or_default();
                let name = if name_address == 0 {
                    Ok(None)
                } else {
                    Self::read_guest_c_string(memory, name_address, 0x80).map(Some)
                };
                let result = if raw_light > 1 {
                    0xD801
                } else {
                    match name.and_then(|name| {
                        self.create_port(max_sessions, raw_light != 0, name.as_deref())
                    }) {
                        Ok((server, client)) => {
                            memory.write_u32(server_out, server)?;
                            memory.write_u32(client_out, client)?;
                            RESULT_SUCCESS
                        }
                        Err(_) => RESULT_INVALID_STATE,
                    }
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_MANAGE_NAMED_PORT => {
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let server_out = cpu.register(0).unwrap_or_default();
                let name =
                    Self::read_guest_c_string(memory, cpu.register(1).unwrap_or_default(), 0x80);
                let max_sessions = cpu.register(2).unwrap_or_default() as usize;
                let result = match name.and_then(|name| self.manage_named_port(&name, max_sessions))
                {
                    Ok(server) => {
                        memory.write_u32(server_out, server)?;
                        RESULT_SUCCESS
                    }
                    Err(_) => RESULT_INVALID_STATE,
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_CONNECT_TO_PORT => {
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let session_out = cpu.register(0).unwrap_or_default();
                let port = cpu.register(1).unwrap_or_default() as u32;
                let result = match self.connect_to_port(port) {
                    Ok(session) => {
                        memory.write_u32(session_out, session)?;
                        RESULT_SUCCESS
                    }
                    Err(_) => RESULT_INVALID_HANDLE,
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_ACCEPT_SESSION => {
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let session_out = cpu.register(0).unwrap_or_default();
                let port = cpu.register(1).unwrap_or_default() as u32;
                let result = match self.accept_session(port) {
                    Ok(session) => {
                        memory.write_u32(session_out, session)?;
                        RESULT_SUCCESS
                    }
                    Err(KernelError::NoPendingSession) => 0xF201,
                    Err(_) => RESULT_INVALID_HANDLE,
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_REPLY_AND_RECEIVE => {
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let index_out = cpu.register(0).unwrap_or_default();
                let handles_address = cpu.register(1).unwrap_or_default();
                let count = cpu.register(2).unwrap_or_default() as usize;
                let reply_target = cpu.register(3).unwrap_or_default() as u32;
                let timeout = cpu.register(4).unwrap_or_default() as i64;
                if count > 0x40 {
                    cpu.set_register(0, u64::from(RESULT_TOO_MANY_HANDLES))?;
                    return Ok(SvcAction::Returned);
                }
                let mut handles = Vec::new();
                handles
                    .try_reserve_exact(count)
                    .map_err(|_| KernelError::AllocationFailed)?;
                for index in 0..count {
                    let offset = u64::try_from(index)
                        .ok()
                        .and_then(|index| index.checked_mul(4))
                        .and_then(|offset| handles_address.checked_add(offset))
                        .ok_or(KernelError::AllocationFailed)?;
                    handles.push(memory.read_u32(offset)?);
                }
                match self.reply_and_receive(
                    &handles,
                    reply_target,
                    timeout,
                    index_out,
                    cpu,
                    memory,
                ) {
                    Ok(action) => Ok(action),
                    Err(KernelError::InvalidSessionHandle { .. })
                    | Err(KernelError::InvalidPortHandle { .. }) => {
                        cpu.set_register(0, u64::from(RESULT_INVALID_HANDLE))?;
                        Ok(SvcAction::Returned)
                    }
                    Err(KernelError::IpcFormat(_))
                    | Err(KernelError::UnsupportedIpcDescriptors)
                    | Err(KernelError::UnsupportedIpcHandles)
                    | Err(KernelError::InvalidCmifReply) => {
                        cpu.set_register(0, u64::from(RESULT_INVALID_SIZE))?;
                        Ok(SvcAction::Returned)
                    }
                    Err(error) => Err(error),
                }
            }
            SVC_CREATE_SESSION => {
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let server_out = cpu.register(0).unwrap_or_default();
                let client_out = cpu.register(1).unwrap_or_default();
                let raw_is_light = cpu.register(2).unwrap_or_default() as u32;
                let name = cpu.register(3).unwrap_or_default();
                let result = if raw_is_light > 1 {
                    0xD801
                } else {
                    match self.create_session(raw_is_light != 0, name) {
                        Ok((server, client)) => {
                            memory.write_u32(server_out, server)?;
                            memory.write_u32(client_out, client)?;
                            RESULT_SUCCESS
                        }
                        Err(_) => RESULT_INVALID_STATE,
                    }
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_CREATE_RESOURCE_LIMIT => {
                let result = match self.create_resource_limit() {
                    Ok(handle) => {
                        cpu.set_register(1, u64::from(handle.raw()))?;
                        RESULT_SUCCESS
                    }
                    Err(_) => RESULT_INVALID_STATE,
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_SET_RESOURCE_LIMIT_LIMIT_VALUE => {
                let handle = ResourceLimitHandle(cpu.register(0).unwrap_or_default() as u32);
                let resource =
                    LimitableResource::try_from(cpu.register(1).unwrap_or_default() as u32);
                let limit = cpu.register(2).unwrap_or_default() as i64;
                let result = match resource {
                    Ok(resource) => {
                        match self.set_resource_limit_limit_value(handle, resource, limit) {
                            Ok(()) => RESULT_SUCCESS,
                            Err(KernelError::InvalidResourceLimitHandle { .. }) => {
                                RESULT_INVALID_HANDLE
                            }
                            Err(KernelError::ResourceLimitOwnerMismatch { .. }) => {
                                RESULT_INVALID_HANDLE
                            }
                            Err(_) => RESULT_INVALID_STATE,
                        }
                    }
                    Err(_) => 0xD801,
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_GET_RESOURCE_LIMIT_LIMIT_VALUE
            | SVC_GET_RESOURCE_LIMIT_CURRENT_VALUE
            | SVC_GET_RESOURCE_LIMIT_PEAK_VALUE => {
                let handle = ResourceLimitHandle(cpu.register(1).unwrap_or_default() as u32);
                let resource =
                    LimitableResource::try_from(cpu.register(2).unwrap_or_default() as u32);
                let value = match resource {
                    Ok(resource) => match immediate {
                        SVC_GET_RESOURCE_LIMIT_LIMIT_VALUE => {
                            self.get_resource_limit_limit_value(handle, resource)
                        }
                        SVC_GET_RESOURCE_LIMIT_CURRENT_VALUE => {
                            self.get_resource_limit_current_value(handle, resource)
                        }
                        SVC_GET_RESOURCE_LIMIT_PEAK_VALUE => {
                            self.get_resource_limit_peak_value(handle, resource)
                        }
                        _ => unreachable!(),
                    },
                    Err(error) => Err(error),
                };
                match value {
                    Ok(value) => {
                        cpu.set_register(0, u64::from(RESULT_SUCCESS))?;
                        cpu.set_register(1, value as u64)?;
                    }
                    Err(KernelError::InvalidResourceLimitHandle { .. })
                    | Err(KernelError::ResourceLimitOwnerMismatch { .. }) => {
                        cpu.set_register(0, u64::from(RESULT_INVALID_HANDLE))?;
                    }
                    Err(_) => cpu.set_register(0, u64::from(0xD801_u32))?,
                }
                Ok(SvcAction::Returned)
            }
            SVC_SET_HEAP_SIZE => {
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let result = self.set_heap_size(memory, cpu.register(1).unwrap_or_default());
                cpu.set_register(0, u64::from(result))?;
                if result == RESULT_SUCCESS {
                    cpu.set_register(1, self.heap().0)?;
                }
                Ok(SvcAction::Returned)
            }
            SVC_SET_MEMORY_PERMISSION => {
                let address = cpu.register(0).unwrap_or_default();
                let length =
                    usize::try_from(cpu.register(1).unwrap_or_default()).unwrap_or(usize::MAX);
                let raw_permissions = cpu.register(2).unwrap_or_default() as u32;
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let result = match MemoryPermissions::from_bits(raw_permissions as u8)
                    .filter(|_| raw_permissions <= 7)
                {
                    Some(permissions) => memory
                        .set_permissions_horizon(address, length, permissions)
                        .map_or_else(|error| Self::memory_result_code(&error), |_| RESULT_SUCCESS),
                    None => 0xD801,
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_SET_MEMORY_ATTRIBUTE => {
                let address = cpu.register(0).unwrap_or_default();
                let length =
                    usize::try_from(cpu.register(1).unwrap_or_default()).unwrap_or(usize::MAX);
                let mask = cpu.register(2).unwrap_or_default() as u32;
                let value = cpu.register(3).unwrap_or_default() as u32;
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let valid_attributes = matches!(
                    (mask, value),
                    (0, 0) | (0x08, 0) | (0x08, 0x08) | (0x18, 0x18)
                );
                let result = if valid_attributes {
                    memory
                        .set_attributes(address, length, mask, value)
                        .map_or_else(|error| Self::memory_result_code(&error), |_| RESULT_SUCCESS)
                } else {
                    0xD801
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_MAP_MEMORY => {
                let destination = cpu.register(0).unwrap_or_default();
                let source = cpu.register(1).unwrap_or_default();
                let length =
                    usize::try_from(cpu.register(2).unwrap_or_default()).unwrap_or(usize::MAX);
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let result = memory
                    .map_memory(destination, source, length)
                    .map_or_else(|error| Self::memory_result_code(&error), |_| RESULT_SUCCESS);
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_UNMAP_MEMORY => {
                let destination = cpu.register(0).unwrap_or_default();
                let source = cpu.register(1).unwrap_or_default();
                let length =
                    usize::try_from(cpu.register(2).unwrap_or_default()).unwrap_or(usize::MAX);
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let result = memory
                    .unmap_memory(destination, source, length)
                    .map_or_else(|error| Self::memory_result_code(&error), |_| RESULT_SUCCESS);
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_MAP_SHARED_MEMORY => {
                let handle = MemoryHandle(cpu.register(0).unwrap_or_default() as u32);
                let address = cpu.register(1).unwrap_or_default();
                let size =
                    usize::try_from(cpu.register(2).unwrap_or_default()).unwrap_or(usize::MAX);
                let raw_permissions = cpu.register(3).unwrap_or_default() as u32;
                let pid = self.current_process_id;
                let object = self
                    .process_handle_entry(pid, handle, MemoryHandleRights::MAP)
                    .ok()
                    .and_then(|kind| match kind {
                        ProcessMemoryObject::Shared(id) => self
                            .shared_memories
                            .iter()
                            .find(|entry| entry.id == id)
                            .cloned(),
                        ProcessMemoryObject::Transfer(_) => None,
                    });
                let result = if let Some(shared) = object {
                    if size != shared.memory.size() {
                        RESULT_INVALID_SIZE
                    } else if let Some(permissions) =
                        MemoryPermissions::from_bits(raw_permissions as u8)
                            .filter(|_| raw_permissions <= 7)
                    {
                        let is_remote = shared.owner != pid;
                        let reservation = self.reserve_process_mapping_record(pid).and_then(|()| {
                            if is_remote {
                                self.reserve_process_mapping(pid, size as u64)
                            } else {
                                Ok(())
                            }
                        });
                        match reservation {
                            Err(_) => RESULT_INVALID_MEMORY_STATE,
                            Ok(()) => {
                                let mapped = if is_remote {
                                    memory
                                        .as_deref_mut()
                                        .ok_or(KernelError::MemoryUnavailable)
                                        .and_then(|guest| {
                                            guest
                                                .map_shared_memory(
                                                    address,
                                                    &shared.memory,
                                                    permissions,
                                                )
                                                .map_err(KernelError::from)
                                        })
                                } else {
                                    memory
                                        .as_deref_mut()
                                        .ok_or(KernelError::MemoryUnavailable)
                                        .and_then(|guest| {
                                            guest
                                                .map_shared_memory_as_owner(
                                                    address,
                                                    &shared.memory,
                                                    permissions,
                                                )
                                                .map_err(KernelError::from)
                                        })
                                };
                                match mapped {
                                    Ok(()) => {
                                        self.record_process_mapping(
                                            pid,
                                            ProcessMemoryObject::Shared(shared.id),
                                            address,
                                            size as u64,
                                        )?;
                                        RESULT_SUCCESS
                                    }
                                    Err(KernelError::Memory(error)) => {
                                        if is_remote {
                                            let _ = self.release_process_mapping(pid, size as u64);
                                        }
                                        Self::memory_result_code(&error)
                                    }
                                    Err(_) => {
                                        if is_remote {
                                            let _ = self.release_process_mapping(pid, size as u64);
                                        }
                                        RESULT_INVALID_MEMORY_STATE
                                    }
                                }
                            }
                        }
                    } else {
                        0xD801
                    }
                } else {
                    RESULT_INVALID_HANDLE
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_UNMAP_SHARED_MEMORY => {
                let handle = MemoryHandle(cpu.register(0).unwrap_or_default() as u32);
                let address = cpu.register(1).unwrap_or_default();
                let size =
                    usize::try_from(cpu.register(2).unwrap_or_default()).unwrap_or(usize::MAX);
                let pid = self.current_process_id;
                let object = self
                    .process_handle_entry(pid, handle, MemoryHandleRights::UNMAP)
                    .ok()
                    .and_then(|kind| match kind {
                        ProcessMemoryObject::Shared(id) => self
                            .shared_memories
                            .iter()
                            .find(|entry| entry.id == id)
                            .cloned(),
                        ProcessMemoryObject::Transfer(_) => None,
                    });
                let result = if let Some(shared) = object {
                    if size != shared.memory.size() {
                        RESULT_INVALID_SIZE
                    } else {
                        let object = ProcessMemoryObject::Shared(shared.id);
                        let has_mapping = self.process(pid).ok().is_some_and(|process| {
                            process.mappings.iter().any(|mapping| {
                                mapping.object == object
                                    && mapping.address == address
                                    && mapping.size == size as u64
                            })
                        });
                        if !has_mapping {
                            RESULT_INVALID_STATE
                        } else {
                            let unmap = memory
                                .as_deref_mut()
                                .ok_or(KernelError::MemoryUnavailable)
                                .and_then(|guest| {
                                    guest
                                        .unmap_shared_memory(address, &shared.memory)
                                        .map_err(KernelError::from)
                                });
                            match unmap {
                                Ok(()) => {
                                    self.remove_process_mapping(pid, object, address, size as u64)?;
                                    if shared.owner != pid {
                                        self.release_process_mapping(pid, size as u64)?;
                                    }
                                    RESULT_SUCCESS
                                }
                                Err(KernelError::Memory(error)) => Self::memory_result_code(&error),
                                Err(_) => RESULT_INVALID_MEMORY_STATE,
                            }
                        }
                    }
                } else {
                    RESULT_INVALID_HANDLE
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_CREATE_TRANSFER_MEMORY => {
                let address = cpu.register(1).unwrap_or_default();
                let size =
                    usize::try_from(cpu.register(2).unwrap_or_default()).unwrap_or(usize::MAX);
                let raw_permissions = cpu.register(3).unwrap_or_default() as u32;
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let result = if let Some(permissions) =
                    MemoryPermissions::from_bits(raw_permissions as u8)
                        .filter(|_| raw_permissions <= 7)
                {
                    match self.create_transfer_memory(memory, address, size, permissions) {
                        Ok(handle) => {
                            cpu.set_register(1, u64::from(handle.raw()))?;
                            RESULT_SUCCESS
                        }
                        Err(KernelError::Memory(error)) => Self::memory_result_code(&error),
                        Err(KernelError::ProcessMemoryLimitExceeded { .. }) => {
                            RESULT_INVALID_MEMORY_STATE
                        }
                        Err(_) => RESULT_INVALID_MEMORY_STATE,
                    }
                } else {
                    0xD801
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_CREATE_SHARED_MEMORY => {
                let size =
                    usize::try_from(cpu.register(1).unwrap_or_default()).unwrap_or(usize::MAX);
                let owner_raw = cpu.register(2).unwrap_or_default() as u32;
                let remote_raw = cpu.register(3).unwrap_or_default() as u32;
                let owner =
                    MemoryPermissions::from_bits(owner_raw as u8).filter(|_| owner_raw <= 7);
                let remote =
                    MemoryPermissions::from_bits(remote_raw as u8).filter(|_| remote_raw <= 7);
                let result = match (owner, remote) {
                    (Some(owner_permissions), Some(remote_permissions)) => {
                        match self.create_shared_memory(size, owner_permissions, remote_permissions)
                        {
                            Ok(handle) => {
                                cpu.set_register(1, u64::from(handle.raw()))?;
                                RESULT_SUCCESS
                            }
                            Err(KernelError::Memory(error)) => Self::memory_result_code(&error),
                            Err(_) => RESULT_INVALID_MEMORY_STATE,
                        }
                    }
                    _ => 0xD801,
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_MAP_TRANSFER_MEMORY => {
                let handle = MemoryHandle(cpu.register(0).unwrap_or_default() as u32);
                let address = cpu.register(1).unwrap_or_default();
                let size =
                    usize::try_from(cpu.register(2).unwrap_or_default()).unwrap_or(usize::MAX);
                let raw_permissions = cpu.register(3).unwrap_or_default() as u32;
                let pid = self.current_process_id;
                let object = self
                    .process_handle_entry(pid, handle, MemoryHandleRights::MAP)
                    .ok()
                    .and_then(|kind| match kind {
                        ProcessMemoryObject::Transfer(id) => self
                            .transfer_memories
                            .iter()
                            .find(|entry| entry.id == id)
                            .cloned(),
                        ProcessMemoryObject::Shared(_) => None,
                    });
                let result = if let Some(transfer) = object {
                    if let Some(permissions) = MemoryPermissions::from_bits(raw_permissions as u8)
                        .filter(|_| raw_permissions <= 7)
                    {
                        let is_remote = transfer.owner != pid;
                        let record_reserve = self.reserve_process_mapping_record(pid);
                        let quota_reserve = if is_remote {
                            self.reserve_process_mapping(pid, size as u64)
                        } else {
                            Ok(())
                        };
                        match record_reserve.and(quota_reserve) {
                            Err(_) => RESULT_INVALID_MEMORY_STATE,
                            Ok(()) => {
                                let mapped = memory
                                    .as_deref_mut()
                                    .ok_or(KernelError::MemoryUnavailable)
                                    .and_then(|guest| {
                                        guest
                                            .map_transfer_memory(
                                                address,
                                                &transfer.memory,
                                                size,
                                                permissions,
                                            )
                                            .map_err(KernelError::from)
                                    });
                                match mapped {
                                    Ok(()) => {
                                        self.record_process_mapping(
                                            pid,
                                            ProcessMemoryObject::Transfer(transfer.id),
                                            address,
                                            size as u64,
                                        )?;
                                        RESULT_SUCCESS
                                    }
                                    Err(KernelError::Memory(error)) => {
                                        if is_remote {
                                            let _ = self.release_process_mapping(pid, size as u64);
                                        }
                                        Self::memory_result_code(&error)
                                    }
                                    Err(_) => {
                                        if is_remote {
                                            let _ = self.release_process_mapping(pid, size as u64);
                                        }
                                        RESULT_INVALID_MEMORY_STATE
                                    }
                                }
                            }
                        }
                    } else {
                        0xD801
                    }
                } else {
                    RESULT_INVALID_HANDLE
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_UNMAP_TRANSFER_MEMORY => {
                let handle = MemoryHandle(cpu.register(0).unwrap_or_default() as u32);
                let address = cpu.register(1).unwrap_or_default();
                let size =
                    usize::try_from(cpu.register(2).unwrap_or_default()).unwrap_or(usize::MAX);
                let pid = self.current_process_id;
                let object = self
                    .process_handle_entry(pid, handle, MemoryHandleRights::UNMAP)
                    .ok()
                    .and_then(|kind| match kind {
                        ProcessMemoryObject::Transfer(id) => self
                            .transfer_memories
                            .iter()
                            .find(|entry| entry.id == id)
                            .cloned(),
                        ProcessMemoryObject::Shared(_) => None,
                    });
                let result = if let Some(transfer) = object {
                    let object = ProcessMemoryObject::Transfer(transfer.id);
                    let has_mapping = self.process(pid).ok().is_some_and(|process| {
                        process.mappings.iter().any(|mapping| {
                            mapping.object == object
                                && mapping.address == address
                                && mapping.size == size as u64
                        })
                    });
                    if !has_mapping {
                        RESULT_INVALID_STATE
                    } else {
                        let unmap = memory
                            .as_deref_mut()
                            .ok_or(KernelError::MemoryUnavailable)
                            .and_then(|guest| {
                                guest
                                    .unmap_transfer_memory(address, &transfer.memory, size)
                                    .map_err(KernelError::from)
                            });
                        match unmap {
                            Ok(()) => {
                                self.remove_process_mapping(pid, object, address, size as u64)?;
                                if transfer.owner != pid {
                                    self.release_process_mapping(pid, size as u64)?;
                                }
                                RESULT_SUCCESS
                            }
                            Err(KernelError::Memory(error)) => Self::memory_result_code(&error),
                            Err(_) => RESULT_INVALID_MEMORY_STATE,
                        }
                    }
                } else {
                    RESULT_INVALID_HANDLE
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_QUERY_MEMORY => {
                let info_address = cpu.register(0).unwrap_or_default();
                let page_info_address = cpu.register(1).unwrap_or_default();
                let query_address = cpu.register(2).unwrap_or_default();
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let result = match self.query_memory(query_address, memory) {
                    Ok((info, page_info)) => memory
                        .write(info_address, &info)
                        .and_then(|()| {
                            if page_info_address == 0 {
                                Ok(())
                            } else {
                                memory.write(page_info_address, &page_info)
                            }
                        })
                        .map_or_else(|error| Self::memory_result_code(&error), |_| RESULT_SUCCESS),
                    Err(error) => Self::memory_result_code(&error),
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            0x07 => {
                let process = self
                    .processes
                    .iter_mut()
                    .find(|process| process.id == self.current_process_id)
                    .ok_or(KernelError::InvalidProcessId {
                        id: self.current_process_id.raw(),
                    })?;
                process.exited = true;
                Ok(SvcAction::ExitProcess)
            }
            SVC_CREATE_THREAD => {
                let info = ThreadCreateInfo {
                    entry_pc: cpu.register(1).unwrap_or_default(),
                    argument: cpu.register(2).unwrap_or_default(),
                    stack_top: cpu.register(3).unwrap_or_default(),
                    priority: cpu.register(4).unwrap_or_default() as u32 as i32,
                    processor_id: cpu.register(5).unwrap_or_default() as u32 as i32,
                };
                let handle = self.create_thread(info)?;
                cpu.set_register(0, 0)?;
                cpu.set_register(1, u64::from(handle.raw()))?;
                Ok(SvcAction::Returned)
            }
            SVC_START_THREAD => {
                let handle = ThreadHandle(cpu.register(0).unwrap_or_default() as u32);
                self.start_thread(handle)?;
                cpu.set_register(0, 0)?;
                Ok(SvcAction::Returned)
            }
            SVC_EXIT_THREAD => {
                self.exit_current_thread()?;
                Ok(SvcAction::Reschedule)
            }
            SVC_SLEEP_THREAD => self.sleep_current(cpu.register(0).unwrap_or_default() as i64),
            SVC_GET_THREAD_PRIORITY => {
                let handle = ThreadHandle(cpu.register(1).unwrap_or_default() as u32);
                let priority = self.get_thread_priority(handle)?;
                cpu.set_register(0, 0)?;
                cpu.set_register(1, u64::from(priority))?;
                Ok(SvcAction::Returned)
            }
            SVC_SET_THREAD_PRIORITY => {
                let handle = ThreadHandle(cpu.register(0).unwrap_or_default() as u32);
                let priority = cpu.register(1).unwrap_or_default() as u32 as i32;
                self.set_thread_priority(handle, priority)?;
                cpu.set_register(0, 0)?;
                Ok(SvcAction::Reschedule)
            }
            SVC_GET_THREAD_CORE_MASK => {
                let handle = ThreadHandle(cpu.register(2).unwrap_or_default() as u32);
                let (preferred, affinity) = self.get_thread_core_mask(handle)?;
                cpu.set_register(0, u64::from(RESULT_SUCCESS))?;
                cpu.set_register(1, preferred as u32 as u64)?;
                cpu.set_register(2, affinity)?;
                Ok(SvcAction::Returned)
            }
            SVC_SET_THREAD_CORE_MASK => {
                let handle = ThreadHandle(cpu.register(0).unwrap_or_default() as u32);
                let preferred = cpu.register(1).unwrap_or_default() as u32 as i32;
                let affinity = cpu.register(2).unwrap_or_default();
                self.set_thread_core_mask(handle, preferred, affinity)?;
                cpu.set_register(0, u64::from(RESULT_SUCCESS))?;
                Ok(SvcAction::Reschedule)
            }
            SVC_SIGNAL_EVENT => {
                let handle = EventHandle(cpu.register(0).unwrap_or_default() as u32);
                match self.signal_event(handle) {
                    Ok(()) => cpu.set_register(0, u64::from(RESULT_SUCCESS))?,
                    Err(KernelError::InvalidEventHandle { .. }) => {
                        cpu.set_register(0, u64::from(RESULT_INVALID_HANDLE))?
                    }
                    Err(error) => return Err(error),
                }
                Ok(SvcAction::Returned)
            }
            SVC_CLEAR_EVENT => {
                let handle = EventHandle(cpu.register(0).unwrap_or_default() as u32);
                match self.clear_event(handle) {
                    Ok(()) => cpu.set_register(0, u64::from(RESULT_SUCCESS))?,
                    Err(KernelError::InvalidEventHandle { .. }) => {
                        cpu.set_register(0, u64::from(RESULT_INVALID_HANDLE))?
                    }
                    Err(error) => return Err(error),
                }
                Ok(SvcAction::Returned)
            }
            SVC_CLOSE_HANDLE => {
                let raw_handle = cpu.register(0).unwrap_or_default() as u32;
                let handle = MemoryHandle(raw_handle);
                let has_memory_handle = self
                    .processes
                    .iter()
                    .find(|process| process.id == self.current_process_id)
                    .is_some_and(|process| {
                        process.handles.iter().any(|entry| entry.handle == handle)
                    });
                let result = if has_memory_handle {
                    match self.close_process_memory_handle(
                        self.current_process_id,
                        handle,
                        memory.as_deref_mut(),
                    ) {
                        Ok(()) => RESULT_SUCCESS,
                        Err(KernelError::MemoryObjectBusy { .. }) => RESULT_INVALID_STATE,
                        Err(KernelError::Memory(error)) => Self::memory_result_code(&error),
                        Err(KernelError::MemoryUnavailable) => RESULT_INVALID_MEMORY_STATE,
                        Err(_) => RESULT_INVALID_HANDLE,
                    }
                } else if self
                    .event_handle_owners
                    .contains_key(&EventHandle(raw_handle))
                {
                    match self.close_event_handle_for_process(
                        self.current_process_id,
                        EventHandle(raw_handle),
                    ) {
                        Ok(()) => RESULT_SUCCESS,
                        Err(KernelError::EventHandleBusy { .. }) => RESULT_INVALID_STATE,
                        Err(_) => RESULT_INVALID_HANDLE,
                    }
                } else if self
                    .resource_limits
                    .iter()
                    .any(|entry| entry.handle.raw() == raw_handle && entry.handle_open)
                {
                    match self.close_resource_limit_handle(ResourceLimitHandle(raw_handle)) {
                        Ok(()) => RESULT_SUCCESS,
                        Err(_) => RESULT_INVALID_HANDLE,
                    }
                } else if self.sessions.iter().any(|session| {
                    (session.server_process_id == self.current_process_id
                        && session.server_handle == raw_handle
                        && session.server_open)
                        || (session.client_process_id == self.current_process_id
                            && session.client_handle == raw_handle
                            && session.client_open)
                }) {
                    match self.close_session_handle(raw_handle, memory.as_deref_mut()) {
                        Ok(()) => RESULT_SUCCESS,
                        Err(KernelError::MemoryUnavailable) => RESULT_INVALID_STATE,
                        Err(_) => RESULT_INVALID_HANDLE,
                    }
                } else if self.ports.iter().any(|port| {
                    port.owner_process_id == self.current_process_id
                        && ((port.server_handle == raw_handle && port.server_open)
                            || (port.client_handle == Some(raw_handle) && port.client_open))
                }) {
                    match self.close_port_handle(raw_handle) {
                        Ok(()) => RESULT_SUCCESS,
                        Err(_) => RESULT_INVALID_HANDLE,
                    }
                } else {
                    RESULT_INVALID_HANDLE
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_RESET_SIGNAL => {
                let handle = EventHandle(cpu.register(0).unwrap_or_default() as u32);
                let result =
                    if self.event_handle_owners.get(&handle) != Some(&self.current_process_id) {
                        RESULT_INVALID_HANDLE
                    } else if let Some(canonical) = self.canonical_event_handle(handle) {
                        match self.events.get_mut(&canonical) {
                            Some(event) => {
                                if event.clear_if_signaled() {
                                    RESULT_SUCCESS
                                } else {
                                    RESULT_INVALID_STATE
                                }
                            }
                            None => RESULT_INVALID_HANDLE,
                        }
                    } else {
                        RESULT_INVALID_HANDLE
                    };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_WAIT_SYNCHRONIZATION => {
                let Some(memory) = memory.take() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                self.dispatch_wait_synchronization(cpu, memory)
            }
            SVC_CANCEL_SYNCHRONIZATION => {
                let handle = ThreadHandle(cpu.register(0).unwrap_or_default() as u32);
                let result = match self.cancel_synchronization(handle) {
                    Ok(()) => RESULT_SUCCESS,
                    Err(KernelError::InvalidThreadHandle { .. }) => RESULT_INVALID_HANDLE,
                    Err(error) => return Err(error),
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_ARBITRATE_LOCK => {
                let wait_tag = cpu.register(0).unwrap_or_default() as u32;
                let address = cpu.register(1).unwrap_or_default();
                let self_tag = cpu.register(2).unwrap_or_default() as u32;
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let result = match self.arbitrate_lock(wait_tag, address, self_tag, memory) {
                    Ok(SvcAction::Returned) => RESULT_SUCCESS,
                    Ok(action @ SvcAction::Reschedule) => return Ok(action),
                    Ok(action) => return Ok(action),
                    Err(KernelError::InvalidThreadHandle { .. }) => RESULT_INVALID_HANDLE,
                    Err(KernelError::Memory(error)) => Self::memory_result_code(&error),
                    Err(error) => return Err(error),
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_ARBITRATE_UNLOCK => {
                let address = cpu.register(0).unwrap_or_default();
                let Some(memory) = memory.as_deref_mut() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let result = match self.handoff_mutex(address, memory) {
                    Ok(()) => RESULT_SUCCESS,
                    Err(KernelError::Memory(error)) => Self::memory_result_code(&error),
                    Err(error) => return Err(error),
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_WAIT_PROCESS_WIDE_KEY_ATOMIC => {
                let Some(memory) = memory.take() else {
                    return Err(KernelError::MemoryUnavailable);
                };
                self.wait_process_wide_key_atomic(cpu, memory)
            }
            SVC_SIGNAL_PROCESS_WIDE_KEY => {
                let key_address = cpu.register(0).unwrap_or_default();
                let count = cpu.register(1).unwrap_or_default() as u32 as i32;
                let Some(memory) = memory else {
                    return Err(KernelError::MemoryUnavailable);
                };
                let result = match self.signal_process_wide_key(key_address, count, memory) {
                    Ok(_) => RESULT_SUCCESS,
                    Err(KernelError::Memory(error)) => Self::memory_result_code(&error),
                    Err(error) => return Err(error),
                };
                cpu.set_register(0, u64::from(result))?;
                Ok(SvcAction::Returned)
            }
            SVC_GET_CURRENT_PROCESSOR_NUMBER => {
                cpu.set_register(0, u64::from(self.current_processor))?;
                Ok(SvcAction::Returned)
            }
            _ => Ok(SvcAction::Unhandled { immediate }),
        }
    }

    fn arbitration_error_result(error: &MemoryError) -> u32 {
        match error {
            MemoryError::UnalignedAddress { .. } => 0xCC01,
            _ => Self::memory_result_code(error),
        }
    }

    fn best_arbitration_waiter_index(&self, address: u64) -> Option<usize> {
        self.arbitration_waiters
            .iter()
            .enumerate()
            .filter(|(_, waiter)| waiter.address == address)
            .min_by_key(|(_, waiter)| {
                self.threads
                    .get(&waiter.thread)
                    .map_or(u8::MAX, KernelThread::priority)
            })
            .map(|(index, _)| index)
    }

    fn best_process_wide_key_waiter_index(&self, key_address: u64) -> Option<usize> {
        self.process_wide_key_waiters
            .iter()
            .enumerate()
            .filter(|(_, waiter)| waiter.key_address == key_address)
            .min_by_key(|(_, waiter)| {
                self.threads
                    .get(&waiter.thread)
                    .map_or(u8::MAX, KernelThread::priority)
            })
            .map(|(index, _)| index)
    }

    fn arbitrate_lock(
        &mut self,
        wait_tag: u32,
        address: u64,
        self_tag: u32,
        memory: &mut GuestMemory,
    ) -> Result<SvcAction, KernelError> {
        if address & 3 != 0 {
            return Err(KernelError::Memory(MemoryError::UnalignedAddress {
                address,
            }));
        }
        let lock_word = memory.read_u32(address)?;
        if lock_word != (wait_tag | ARBITRATION_WAITERS_BIT) {
            return Ok(SvcAction::Returned);
        }

        let current = self.current_thread.ok_or(KernelError::NoCurrentThread)?;
        if self
            .arbitration_waiters
            .iter()
            .any(|waiter| waiter.thread == current && waiter.address == address)
        {
            return Err(KernelError::InvalidThreadState {
                handle: current.raw(),
                state: self.thread(current)?.state,
            });
        }
        self.arbitration_waiters
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;

        self.arbitration_waiters.push(ArbitrationWaiter {
            thread: current,
            address,
            tag: self_tag,
            result: RESULT_SUCCESS,
        });
        let thread = self
            .threads
            .get_mut(&current)
            .ok_or(KernelError::InvalidThreadHandle {
                handle: current.raw(),
            })?;
        thread.state = ThreadState::Waiting(WaitReason::Arbitration(address));
        thread.wake_deadline_ns = None;
        self.current_thread = None;
        self.schedule_next()?;
        Ok(SvcAction::Reschedule)
    }

    fn handoff_mutex(&mut self, address: u64, memory: &mut GuestMemory) -> Result<(), KernelError> {
        if address & 3 != 0 {
            return Err(KernelError::Memory(MemoryError::UnalignedAddress {
                address,
            }));
        }
        let Some(index) = self.best_arbitration_waiter_index(address) else {
            memory.write_u32(address, 0)?;
            return Ok(());
        };

        let waiter = self.arbitration_waiters[index];
        let remaining = self
            .arbitration_waiters
            .iter()
            .enumerate()
            .any(|(other_index, candidate)| other_index != index && candidate.address == address);
        let lock_word = waiter.tag
            | if remaining {
                ARBITRATION_WAITERS_BIT
            } else {
                0
            };
        let ready_order = self.allocate_ready_order()?;
        memory.write_u32(address, lock_word)?;

        self.arbitration_waiters.remove(index);
        let thread =
            self.threads
                .get_mut(&waiter.thread)
                .ok_or(KernelError::InvalidThreadHandle {
                    handle: waiter.thread.raw(),
                })?;
        thread.state = ThreadState::Runnable;
        thread.ready_order = ready_order;
        thread.wake_deadline_ns = None;
        thread.pending_svc_result = Some((waiter.result, 0));
        Ok(())
    }

    fn queue_mutex_reacquire(
        &mut self,
        thread_handle: ThreadHandle,
        mutex_address: u64,
        tag: u32,
        result: u32,
        memory: &mut GuestMemory,
    ) -> Result<(), KernelError> {
        if mutex_address & 3 != 0 {
            return Err(KernelError::Memory(MemoryError::UnalignedAddress {
                address: mutex_address,
            }));
        }
        let lock_word = memory.read_u32(mutex_address)?;
        let already_waiting = self
            .arbitration_waiters
            .iter()
            .any(|waiter| waiter.thread == thread_handle);
        if already_waiting {
            return Ok(());
        }

        self.arbitration_waiters
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        self.arbitration_waiters.push(ArbitrationWaiter {
            thread: thread_handle,
            address: mutex_address,
            tag,
            result,
        });

        let state = self.thread(thread_handle)?.state;
        if !matches!(state, ThreadState::Waiting(_)) {
            return Err(KernelError::InvalidThreadState {
                handle: thread_handle.raw(),
                state,
            });
        }
        if lock_word != 0 {
            memory.write_u32(mutex_address, lock_word | ARBITRATION_WAITERS_BIT)?;
            if let Some(thread) = self.threads.get_mut(&thread_handle) {
                thread.state = ThreadState::Waiting(WaitReason::Arbitration(mutex_address));
                thread.wake_deadline_ns = None;
            }
        } else {
            if let Some(thread) = self.threads.get_mut(&thread_handle) {
                thread.state = ThreadState::Waiting(WaitReason::Arbitration(mutex_address));
                thread.wake_deadline_ns = None;
            }
            self.handoff_mutex(mutex_address, memory)?;
        }
        Ok(())
    }

    fn wait_process_wide_key_atomic(
        &mut self,
        cpu: &mut Aarch64Cpu,
        memory: &mut GuestMemory,
    ) -> Result<SvcAction, KernelError> {
        let key_address = cpu.register(0).unwrap_or_default();
        let mutex_address = cpu.register(1).unwrap_or_default();
        let tag = cpu.register(2).unwrap_or_default() as u32;
        let timeout_ns = cpu.register(3).unwrap_or_default() as i64;
        if mutex_address & 3 != 0 || key_address & 3 != 0 {
            cpu.set_register(0, u64::from(0xCC01_u32))?;
            return Ok(SvcAction::Returned);
        }
        if timeout_ns < -1 {
            cpu.set_register(0, u64::from(RESULT_INVALID_SIZE))?;
            return Ok(SvcAction::Returned);
        }
        if timeout_ns == 0 {
            cpu.set_register(0, u64::from(RESULT_TIMEOUT))?;
            return Ok(SvcAction::Returned);
        }

        // Validate both guest words before queuing or releasing the mutex.
        if let Err(error) = memory.read_u32(mutex_address) {
            cpu.set_register(0, u64::from(Self::arbitration_error_result(&error)))?;
            return Ok(SvcAction::Returned);
        }
        if let Err(error) = memory.read_u32(key_address) {
            cpu.set_register(0, u64::from(Self::arbitration_error_result(&error)))?;
            return Ok(SvcAction::Returned);
        }
        self.process_wide_key_waiters
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;

        let current = self.current_thread.ok_or(KernelError::NoCurrentThread)?;
        let deadline = if timeout_ns == -1 {
            None
        } else {
            Some(
                self.clock_ns
                    .checked_add(timeout_ns as u64)
                    .ok_or(KernelError::InvalidWaitTimeout { timeout_ns })?,
            )
        };

        // Queue the condition waiter before releasing the mutex. The key is
        // identified by its guest address; this SVC does not modify key bytes.
        self.process_wide_key_waiters.push(ProcessWideKeyWaiter {
            thread: current,
            key_address,
            mutex_address,
            tag,
        });
        self.handoff_mutex(mutex_address, memory)?;

        let thread = self
            .threads
            .get_mut(&current)
            .ok_or(KernelError::InvalidThreadHandle {
                handle: current.raw(),
            })?;
        thread.state = ThreadState::Waiting(WaitReason::ProcessWideKey(key_address));
        thread.wake_deadline_ns = deadline;
        self.current_thread = None;
        self.schedule_next()?;
        Ok(SvcAction::Reschedule)
    }

    fn signal_process_wide_key(
        &mut self,
        key_address: u64,
        count: i32,
        memory: &mut GuestMemory,
    ) -> Result<usize, KernelError> {
        if key_address & 3 != 0 {
            return Err(KernelError::Memory(MemoryError::UnalignedAddress {
                address: key_address,
            }));
        }
        let wake_limit = if count <= 0 {
            usize::MAX
        } else {
            count as usize
        };
        let mut woken = 0;
        while woken < wake_limit {
            let Some(index) = self.best_process_wide_key_waiter_index(key_address) else {
                break;
            };
            let waiter = self.process_wide_key_waiters.remove(index);
            self.queue_mutex_reacquire(
                waiter.thread,
                waiter.mutex_address,
                waiter.tag,
                RESULT_SUCCESS,
                memory,
            )?;
            woken += 1;
        }
        Ok(woken)
    }

    fn dispatch_wait_synchronization(
        &mut self,
        cpu: &mut Aarch64Cpu,
        memory: &mut GuestMemory,
    ) -> Result<SvcAction, KernelError> {
        let current = self.current_thread.ok_or(KernelError::NoCurrentThread)?;
        let cancel_pending = self
            .threads
            .get_mut(&current)
            .is_some_and(|thread| std::mem::take(&mut thread.cancel_sync_pending));
        if cancel_pending {
            cpu.set_register(0, u64::from(RESULT_INTERRUPTED))?;
            return Ok(SvcAction::Returned);
        }

        let count = cpu.register(2).unwrap_or_default() as u32 as i32;
        if count < 0 {
            cpu.set_register(0, u64::from(RESULT_INVALID_SIZE))?;
            return Ok(SvcAction::Returned);
        }
        if count > 0x40 {
            cpu.set_register(0, u64::from(RESULT_TOO_MANY_HANDLES))?;
            return Ok(SvcAction::Returned);
        }

        let timeout_ns = cpu.register(3).unwrap_or_default() as i64;
        if timeout_ns < -1 {
            cpu.set_register(0, u64::from(RESULT_INVALID_SIZE))?;
            return Ok(SvcAction::Returned);
        }

        let mut handles = Vec::new();
        handles
            .try_reserve_exact(count as usize)
            .map_err(|_| KernelError::AllocationFailed)?;
        if count > 0 {
            let byte_count = (count as usize)
                .checked_mul(4)
                .ok_or(KernelError::InvalidWaitCount { count })?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(byte_count)
                .map_err(|_| KernelError::AllocationFailed)?;
            bytes.resize(byte_count, 0);
            if let Err(error) = memory.read(cpu.register(1).unwrap_or_default(), &mut bytes) {
                cpu.set_register(0, u64::from(Self::memory_result_code(&error)))?;
                return Ok(SvcAction::Returned);
            }
            for chunk in bytes.as_chunks::<4>().0 {
                handles.push(u32::from_le_bytes(*chunk));
            }
        }

        // Horizon validates the complete handle array before waiting on any object.
        for raw in &handles {
            let event_handle = EventHandle(*raw);
            let event_exists = self.event_handle_owners.get(&event_handle)
                == Some(&self.current_process_id)
                && self.canonical_event_handle(event_handle).is_some();
            let thread_exists = self.threads.contains_key(&ThreadHandle(*raw));
            if !event_exists && !thread_exists {
                cpu.set_register(0, u64::from(RESULT_INVALID_HANDLE))?;
                return Ok(SvcAction::Returned);
            }
        }

        for (index, raw) in handles.iter().copied().enumerate() {
            let canonical = self.canonical_event_handle(EventHandle(raw));
            if let Some(event) = canonical.and_then(|canonical| self.events.get_mut(&canonical)) {
                if event.is_signaled() {
                    let _ = event.wait(current)?;
                    cpu.set_register(0, u64::from(RESULT_SUCCESS))?;
                    cpu.set_register(1, index as u64)?;
                    return Ok(SvcAction::Returned);
                }
            } else if self
                .threads
                .get(&ThreadHandle(raw))
                .is_some_and(|thread| thread.state == ThreadState::Terminated)
            {
                cpu.set_register(0, u64::from(RESULT_SUCCESS))?;
                cpu.set_register(1, index as u64)?;
                return Ok(SvcAction::Returned);
            }
        }

        if timeout_ns == 0 {
            cpu.set_register(0, u64::from(RESULT_TIMEOUT))?;
            return Ok(SvcAction::Returned);
        }

        let deadline_ns = if timeout_ns == -1 {
            None
        } else {
            Some(
                self.clock_ns
                    .checked_add(timeout_ns as u64)
                    .ok_or(KernelError::InvalidWaitTimeout { timeout_ns })?,
            )
        };

        // All handles were validated before any wait queue is modified.
        for raw in &handles {
            let canonical = self.canonical_event_handle(EventHandle(*raw));
            if let Some(event) = canonical.and_then(|canonical| self.events.get_mut(&canonical)) {
                let _ = event.wait(current)?;
            }
        }

        let thread = self
            .threads
            .get_mut(&current)
            .ok_or(KernelError::InvalidThreadHandle {
                handle: current.raw(),
            })?;
        thread.state = ThreadState::Waiting(WaitReason::Synchronization);
        thread.wake_deadline_ns = deadline_ns;
        thread.pending_wait = Some(PendingWait { handles });
        self.current_thread = None;
        self.schedule_next()?;
        Ok(SvcAction::Reschedule)
    }

    fn complete_wait_for_signal(
        &mut self,
        waiter: ThreadHandle,
        signaled_handle: u32,
    ) -> Result<(), KernelError> {
        let ready = self
            .threads
            .get(&waiter)
            .and_then(|thread| thread.pending_wait.as_ref())
            .and_then(|pending| {
                pending.handles.iter().enumerate().find_map(|(index, raw)| {
                    if *raw == signaled_handle {
                        return Some((index, *raw));
                    }
                    if self
                        .canonical_event_handle(EventHandle(*raw))
                        .and_then(|canonical| self.events.get(&canonical))
                        .is_some_and(KernelEvent::is_signaled)
                    {
                        return Some((index, *raw));
                    }
                    if self
                        .threads
                        .get(&ThreadHandle(*raw))
                        .is_some_and(|thread| thread.state == ThreadState::Terminated)
                    {
                        return Some((index, *raw));
                    }
                    None
                })
            });

        let Some((index, ready_handle)) = ready else {
            return Ok(());
        };

        // The event that directly woke an auto-reset waiter has already
        // consumed its signal in KernelEvent::signal().
        if ready_handle != signaled_handle
            && let Some(canonical) = self.canonical_event_handle(EventHandle(ready_handle))
            && let Some(event) = self.events.get_mut(&canonical)
        {
            let _ = event.wait(waiter)?;
        }

        self.remove_thread_from_event_waiters(waiter);
        if let Some(thread) = self.threads.get_mut(&waiter) {
            thread.pending_wait = None;
            thread.pending_svc_result = Some((RESULT_SUCCESS, index as u64));
            thread.wake_deadline_ns = None;
        }
        self.wake_thread(waiter)
    }

    fn wake_waiters_for_terminated_thread(
        &mut self,
        terminated: ThreadHandle,
    ) -> Result<(), KernelError> {
        let raw = terminated.raw();
        let waiters: Vec<ThreadHandle> = self
            .threads
            .values()
            .filter(|thread| {
                thread
                    .pending_wait
                    .as_ref()
                    .is_some_and(|pending| pending.handles.contains(&raw))
            })
            .map(KernelThread::handle)
            .collect();

        for waiter in waiters {
            self.complete_wait_for_signal(waiter, raw)?;
        }
        Ok(())
    }

    fn remove_thread_from_event_waiters(&mut self, thread: ThreadHandle) {
        for event in self.events.values_mut() {
            event.remove_waiter(thread);
        }
    }

    fn interrupt_ipc_wait(&mut self, handle: ThreadHandle, result: u32) -> Result<(), KernelError> {
        let server_waiting = self
            .threads
            .get(&handle)
            .is_some_and(|thread| thread.pending_ipc_wait.is_some());
        if server_waiting {
            if let Some(thread) = self.threads.get_mut(&handle) {
                thread.pending_ipc_wait = None;
                thread.pending_ipc_incoming = None;
                thread.pending_svc_result = Some((result, 0));
                thread.wake_deadline_ns = None;
            }
            self.wake_thread(handle)?;
            return Ok(());
        }

        let mut removed_request = None;
        for session in &mut self.sessions {
            if let Some(index) = session
                .pending_requests
                .iter()
                .position(|request| request.client_thread == Some(handle))
            {
                removed_request = session.pending_requests.remove(index);
                break;
            }
            if let Some(request) = session.active_request.as_mut()
                && request.client_thread == Some(handle)
            {
                request.client_cancelled = true;
                break;
            }
        }
        if let Some(request) = removed_request
            && request.ipc_charge_bytes != 0
        {
            self.release_process_memory(
                request.server_process_id,
                ProcessMemoryClass::Ipc,
                request.ipc_charge_bytes,
            )?;
        }
        if let Some(thread) = self.threads.get_mut(&handle) {
            thread.pending_ipc_wait = None;
            thread.pending_ipc_incoming = None;
            thread.pending_svc_result = Some((result, 0));
            thread.wake_deadline_ns = None;
        }
        self.wake_thread(handle)?;
        Ok(())
    }

    fn cancel_synchronization(&mut self, handle: ThreadHandle) -> Result<(), KernelError> {
        let state = self.thread(handle)?.state;
        if state == ThreadState::Waiting(WaitReason::Ipc) {
            return self.interrupt_ipc_wait(handle, RESULT_INTERRUPTED);
        }
        let is_waiting = self
            .threads
            .get(&handle)
            .is_some_and(|thread| thread.pending_wait.is_some());

        if is_waiting {
            self.remove_thread_from_event_waiters(handle);
            if let Some(thread) = self.threads.get_mut(&handle) {
                thread.pending_wait = None;
                thread.pending_svc_result = Some((RESULT_INTERRUPTED, 0));
                thread.wake_deadline_ns = None;
            }
            if state == ThreadState::Waiting(WaitReason::Synchronization) {
                self.wake_thread(handle)?;
            } else if let Some(thread) = self.threads.get_mut(&handle) {
                thread.cancel_sync_pending = true;
            }
        } else if let Some(thread) = self.threads.get_mut(&handle) {
            thread.cancel_sync_pending = true;
        }

        Ok(())
    }

    fn sleep_current(&mut self, nanoseconds: i64) -> Result<SvcAction, KernelError> {
        if nanoseconds == 0 || nanoseconds == -1 || nanoseconds == -2 {
            self.yield_current()?;
            return Ok(SvcAction::Reschedule);
        }
        if nanoseconds < 0 {
            return Err(KernelError::InvalidSleepDuration { nanoseconds });
        }
        let deadline = self
            .clock_ns
            .checked_add(nanoseconds as u64)
            .ok_or(KernelError::InvalidSleepDuration { nanoseconds })?;
        let handle = self
            .current_thread
            .take()
            .ok_or(KernelError::NoCurrentThread)?;
        let thread = self
            .threads
            .get_mut(&handle)
            .ok_or(KernelError::InvalidThreadHandle {
                handle: handle.raw(),
            })?;
        thread.state = ThreadState::Waiting(WaitReason::Sleep);
        thread.wake_deadline_ns = Some(deadline);
        self.schedule_next()?;
        Ok(SvcAction::Reschedule)
    }

    fn allocate_handle(&mut self) -> Result<u32, KernelError> {
        let raw = self.next_handle;
        if raw == 0 {
            return Err(KernelError::HandleSpaceExhausted);
        }
        self.next_handle = raw
            .checked_add(1)
            .ok_or(KernelError::HandleSpaceExhausted)?;
        Ok(raw)
    }

    fn create_shared_memory(
        &mut self,
        size: usize,
        owner_permissions: MemoryPermissions,
        remote_permissions: MemoryPermissions,
    ) -> Result<MemoryHandle, KernelError> {
        let process_id = self.current_process_id;
        let size_u64 =
            u64::try_from(size).map_err(|_| KernelError::ProcessMemoryLimitExceeded {
                requested: u64::MAX,
                limit: 0,
            })?;
        let process_index = self
            .processes
            .iter()
            .position(|process| process.id == process_id)
            .ok_or(KernelError::InvalidProcessId {
                id: process_id.raw(),
            })?;
        let process = &self.processes[process_index];
        let new_owned = process.owned_memory_bytes.checked_add(size_u64).ok_or(
            KernelError::ProcessMemoryLimitExceeded {
                requested: u64::MAX,
                limit: process.memory_limit_bytes,
            },
        )?;
        let requested_total = process.memory_usage_bytes().checked_add(size_u64).ok_or(
            KernelError::ProcessMemoryLimitExceeded {
                requested: u64::MAX,
                limit: process.memory_limit_bytes,
            },
        )?;
        if requested_total > process.memory_limit_bytes {
            return Err(KernelError::ProcessMemoryLimitExceeded {
                requested: requested_total,
                limit: process.memory_limit_bytes,
            });
        }
        let pool = process.memory_pool;
        self.processes[process_index]
            .handles
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        self.shared_memories
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        let object = SharedMemory::try_new(size, owner_permissions, remote_permissions)?;
        let object_id = object.object_id();
        let handle = MemoryHandle(self.allocate_handle()?);
        self.memory_pools.reserve(pool, size_u64)?;
        if let Err(error) = self.adjust_process_resource_limit(
            process_id,
            LimitableResource::PhysicalMemoryMax,
            i64::try_from(size_u64).map_err(|_| KernelError::AllocationFailed)?,
        ) {
            self.memory_pools.release(pool, size_u64)?;
            return Err(error);
        }
        self.processes[process_index]
            .handles
            .push(ProcessMemoryHandle {
                handle,
                object: ProcessMemoryObject::Shared(object_id),
                rights: MemoryHandleRights::ALL,
            });
        self.processes[process_index].owned_memory_bytes = new_owned;
        self.shared_memories.push(KernelSharedMemoryObject {
            id: object_id,
            owner: process_id,
            memory: object,
            handle_count: 1,
        });
        Ok(handle)
    }

    fn create_transfer_memory(
        &mut self,
        memory: &mut GuestMemory,
        address: u64,
        size: usize,
        permissions: MemoryPermissions,
    ) -> Result<MemoryHandle, KernelError> {
        let process_id = self.current_process_id;
        let process_index = self
            .processes
            .iter()
            .position(|process| process.id == process_id)
            .ok_or(KernelError::InvalidProcessId {
                id: process_id.raw(),
            })?;
        self.processes[process_index]
            .handles
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        self.transfer_memories
            .try_reserve(1)
            .map_err(|_| KernelError::AllocationFailed)?;
        // Reserve the kernel handle and ResourceLimit count before reprotecting source pages.
        let handle = MemoryHandle(self.allocate_handle()?);
        self.adjust_process_resource_limit(
            process_id,
            LimitableResource::TransferMemoryCountMax,
            1,
        )?;
        let object = match memory.create_transfer_memory(address, size, permissions) {
            Ok(object) => object,
            Err(error) => {
                self.adjust_process_resource_limit(
                    process_id,
                    LimitableResource::TransferMemoryCountMax,
                    -1,
                )?;
                return Err(KernelError::Memory(error));
            }
        };
        let object_id = object.object_id();
        self.processes[process_index]
            .handles
            .push(ProcessMemoryHandle {
                handle,
                object: ProcessMemoryObject::Transfer(object_id),
                rights: MemoryHandleRights::ALL,
            });
        self.transfer_memories.push(KernelTransferMemoryObject {
            id: object_id,
            owner: process_id,
            memory: object,
            handle_count: 1,
        });
        Ok(handle)
    }

    fn reserve_process_mapping(
        &mut self,
        process_id: ProcessId,
        size: u64,
    ) -> Result<(), KernelError> {
        let index = self
            .processes
            .iter()
            .position(|process| process.id == process_id)
            .ok_or(KernelError::InvalidProcessId {
                id: process_id.raw(),
            })?;
        let process = &self.processes[index];
        let requested = process.memory_usage_bytes().checked_add(size).ok_or(
            KernelError::ProcessMemoryLimitExceeded {
                requested: u64::MAX,
                limit: process.memory_limit_bytes,
            },
        )?;
        if requested > process.memory_limit_bytes {
            return Err(KernelError::ProcessMemoryLimitExceeded {
                requested,
                limit: process.memory_limit_bytes,
            });
        }
        let mapped = process
            .mapped_memory_bytes
            .checked_add(size)
            .ok_or(KernelError::AllocationFailed)?;
        let pool = process.memory_pool;
        self.memory_pools.reserve(pool, size)?;
        if let Err(error) = self.adjust_process_resource_limit(
            process_id,
            LimitableResource::PhysicalMemoryMax,
            i64::try_from(size).map_err(|_| KernelError::AllocationFailed)?,
        ) {
            self.memory_pools.release(pool, size)?;
            return Err(error);
        }
        self.processes[index].mapped_memory_bytes = mapped;
        Ok(())
    }

    fn release_process_mapping(
        &mut self,
        process_id: ProcessId,
        size: u64,
    ) -> Result<(), KernelError> {
        let index = self
            .processes
            .iter()
            .position(|process| process.id == process_id)
            .ok_or(KernelError::InvalidProcessId {
                id: process_id.raw(),
            })?;
        let process = &self.processes[index];
        let remaining = process
            .mapped_memory_bytes
            .checked_sub(size)
            .ok_or(KernelError::AllocationFailed)?;
        let pool = process.memory_pool;
        self.memory_pools.release(pool, size)?;
        self.adjust_process_resource_limit(
            process_id,
            LimitableResource::PhysicalMemoryMax,
            -i64::try_from(size).map_err(|_| KernelError::AllocationFailed)?,
        )?;
        self.processes[index].mapped_memory_bytes = remaining;
        Ok(())
    }

    fn close_process_memory_handle(
        &mut self,
        process_id: ProcessId,
        handle: MemoryHandle,
        memory: Option<&mut GuestMemory>,
    ) -> Result<(), KernelError> {
        let process_index = self
            .processes
            .iter()
            .position(|process| process.id == process_id)
            .ok_or(KernelError::InvalidProcessId {
                id: process_id.raw(),
            })?;
        let handle_index = self.processes[process_index]
            .handles
            .iter()
            .position(|entry| entry.handle == handle)
            .ok_or(KernelError::InvalidMemoryHandle {
                handle: handle.raw(),
            })?;
        let entry = self.processes[process_index].handles[handle_index];
        if !entry.rights.contains(MemoryHandleRights::CLOSE) {
            return Err(KernelError::MemoryHandleRightsViolation {
                handle: handle.raw(),
            });
        }

        match entry.object {
            ProcessMemoryObject::Shared(object_id) => {
                let object_index = self
                    .shared_memories
                    .iter()
                    .position(|object| object.id == object_id)
                    .ok_or(KernelError::InvalidMemoryHandle {
                        handle: handle.raw(),
                    })?;
                let object = &self.shared_memories[object_index];
                if self
                    .process_has_object_mapping(process_id, ProcessMemoryObject::Shared(object_id))
                    || (object.handle_count == 1 && object.memory.mapping_count() != 0)
                {
                    return Err(KernelError::MemoryObjectBusy {
                        handle: handle.raw(),
                    });
                }
                let last_handle = object.handle_count == 1;
                if last_handle {
                    let owner = object.owner;
                    let size = u64::try_from(object.memory.size())
                        .map_err(|_| KernelError::AllocationFailed)?;
                    let owner_index = self
                        .processes
                        .iter()
                        .position(|process| process.id == owner)
                        .ok_or(KernelError::InvalidProcessId { id: owner.raw() })?;
                    let owner_process = &self.processes[owner_index];
                    let owned_remaining = owner_process
                        .owned_memory_bytes
                        .checked_sub(size)
                        .ok_or(KernelError::AllocationFailed)?;
                    let owner_pool = owner_process.memory_pool;
                    self.memory_pools.release(owner_pool, size)?;
                    self.adjust_process_resource_limit(
                        owner,
                        LimitableResource::PhysicalMemoryMax,
                        -i64::try_from(size).map_err(|_| KernelError::AllocationFailed)?,
                    )?;
                    self.processes[owner_index].owned_memory_bytes = owned_remaining;
                    self.shared_memories.remove(object_index);
                } else {
                    self.shared_memories[object_index].handle_count -= 1;
                }
                self.processes[process_index].handles.remove(handle_index);
            }
            ProcessMemoryObject::Transfer(object_id) => {
                let object_index = self
                    .transfer_memories
                    .iter()
                    .position(|object| object.id == object_id)
                    .ok_or(KernelError::InvalidMemoryHandle {
                        handle: handle.raw(),
                    })?;
                let transfer_object = self.transfer_memories[object_index].clone();
                if self.process_has_object_mapping(
                    process_id,
                    ProcessMemoryObject::Transfer(object_id),
                ) {
                    return Err(KernelError::MemoryObjectBusy {
                        handle: handle.raw(),
                    });
                }
                if transfer_object.handle_count > 1 {
                    if transfer_object.owner == process_id {
                        return Err(KernelError::MemoryObjectBusy {
                            handle: handle.raw(),
                        });
                    }
                    self.processes[process_index].handles.remove(handle_index);
                    self.transfer_memories[object_index].handle_count -= 1;
                } else {
                    let object = transfer_object;
                    if object.owner != process_id || object.memory.mapping_count() != 0 {
                        return Err(KernelError::MemoryObjectBusy {
                            handle: handle.raw(),
                        });
                    }
                    let memory = memory.ok_or(KernelError::MemoryUnavailable)?;
                    self.adjust_process_resource_limit(
                        object.owner,
                        LimitableResource::TransferMemoryCountMax,
                        -1,
                    )?;
                    if let Err(error) = memory.release_transfer_memory(&object.memory) {
                        self.adjust_process_resource_limit(
                            object.owner,
                            LimitableResource::TransferMemoryCountMax,
                            1,
                        )?;
                        return Err(KernelError::Memory(error));
                    }
                    self.processes[process_index].handles.remove(handle_index);
                    self.transfer_memories.remove(object_index);
                }
            }
        }
        Ok(())
    }

    fn allocate_ready_order(&mut self) -> Result<u64, KernelError> {
        let order = self.next_ready_order;
        self.next_ready_order = order
            .checked_add(1)
            .ok_or(KernelError::SchedulerSequenceOverflow)?;
        Ok(order)
    }
}

/// Result of trying to acquire a mutex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutexAcquire {
    /// The caller acquired an unowned mutex.
    Acquired,
    /// The caller was added to the wait queue.
    Queued,
}

/// A non-recursive FIFO kernel mutex with direct owner hand-off.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KernelMutex {
    owner: Option<ThreadHandle>,
    waiters: VecDeque<ThreadHandle>,
}

impl KernelMutex {
    /// Returns the current owner, if any.
    pub const fn owner(&self) -> Option<ThreadHandle> {
        self.owner
    }

    /// Attempts to acquire the mutex for a thread.
    pub fn acquire(&mut self, thread: ThreadHandle) -> Result<MutexAcquire, KernelError> {
        match self.owner {
            None => {
                self.owner = Some(thread);
                Ok(MutexAcquire::Acquired)
            }
            Some(owner) if owner == thread => Err(KernelError::RecursiveMutexLock),
            Some(_) => {
                if !self.waiters.contains(&thread) {
                    self.waiters
                        .try_reserve(1)
                        .map_err(|_| KernelError::AllocationFailed)?;
                    self.waiters.push_back(thread);
                }
                Ok(MutexAcquire::Queued)
            }
        }
    }

    /// Releases the mutex and transfers ownership to the oldest waiter.
    pub fn release(&mut self, thread: ThreadHandle) -> Result<Option<ThreadHandle>, KernelError> {
        if self.owner != Some(thread) {
            return Err(KernelError::MutexNotOwned);
        }
        self.owner = self.waiters.pop_front();
        Ok(self.owner)
    }
}

/// Event reset behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventResetMode {
    /// Signal remains set until cleared; signaling wakes all waiters.
    Manual,
    /// Signal is consumed by one waiter; otherwise it remains pending.
    Auto,
}

/// Result of waiting on an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventWait {
    /// Event was already signaled; the wait completed immediately.
    Signaled,
    /// Caller was queued and must be blocked by the scheduler.
    Queued,
}

/// An event primitive with explicit manual/auto reset semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelEvent {
    owner_process_id: ProcessId,
    mode: EventResetMode,
    signaled: bool,
    waiters: VecDeque<ThreadHandle>,
}

impl KernelEvent {
    /// Creates an unsignaled event without a process owner for standalone tests.
    pub fn new(mode: EventResetMode) -> Self {
        Self::new_for_process(mode, ProcessId(0))
    }

    fn new_for_process(mode: EventResetMode, owner_process_id: ProcessId) -> Self {
        Self {
            owner_process_id,
            mode,
            signaled: false,
            waiters: VecDeque::new(),
        }
    }

    /// Returns whether the event is currently signaled.
    pub const fn is_signaled(&self) -> bool {
        self.signaled
    }

    /// Waits for the event or queues the caller.
    pub fn wait(&mut self, thread: ThreadHandle) -> Result<EventWait, KernelError> {
        if self.signaled {
            if self.mode == EventResetMode::Auto {
                self.signaled = false;
            }
            return Ok(EventWait::Signaled);
        }
        if !self.waiters.contains(&thread) {
            self.waiters
                .try_reserve(1)
                .map_err(|_| KernelError::AllocationFailed)?;
            self.waiters.push_back(thread);
        }
        Ok(EventWait::Queued)
    }

    /// Signals the event and returns threads to wake in FIFO order.
    pub fn signal(&mut self) -> Result<Vec<ThreadHandle>, KernelError> {
        let wake_count = match self.mode {
            EventResetMode::Manual => self.waiters.len(),
            EventResetMode::Auto => usize::from(!self.waiters.is_empty()),
        };
        let mut waking = Vec::new();
        waking
            .try_reserve_exact(wake_count)
            .map_err(|_| KernelError::AllocationFailed)?;
        match self.mode {
            EventResetMode::Manual => {
                self.signaled = true;
                waking.extend(self.waiters.drain(..));
            }
            EventResetMode::Auto => {
                if let Some(waiter) = self.waiters.pop_front() {
                    waking.push(waiter);
                    self.signaled = false;
                } else {
                    self.signaled = true;
                }
            }
        }
        Ok(waking)
    }

    /// Clears the signal state without changing queued waiters.
    pub fn clear(&mut self) {
        self.signaled = false;
    }

    /// Removes a thread from this event's wait queue.
    pub fn remove_waiter(&mut self, thread: ThreadHandle) {
        self.waiters.retain(|waiter| *waiter != thread);
    }

    /// Clears a signal and reports whether it had been set.
    pub fn clear_if_signaled(&mut self) -> bool {
        let was_signaled = self.signaled;
        self.signaled = false;
        was_signaled
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EventHandle, EventResetMode, EventWait, Kernel, KernelError, KernelEvent, KernelMutex,
        MutexAcquire, SVC_CREATE_THREAD, SVC_EXIT_THREAD, SVC_GET_THREAD_PRIORITY,
        SVC_SET_THREAD_PRIORITY, SVC_SLEEP_THREAD, SVC_START_THREAD, SvcAction, ThreadCreateInfo,
        ThreadHandle, ThreadState, WaitReason,
    };
    use std::error::Error;
    use switch1_cpu::Aarch64Cpu;
    use switch1_memory::{GuestMemory, MEMORY_STATE_HEAP, PAGE_SIZE};

    fn thread_info(priority: i32, processor_id: i32) -> ThreadCreateInfo {
        ThreadCreateInfo {
            entry_pc: 0x1000,
            argument: 0x55,
            stack_top: 0x8000,
            priority,
            processor_id,
        }
    }

    #[test]
    fn creates_starts_and_schedules_by_priority_fifo() -> Result<(), Box<dyn Error>> {
        let mut kernel = Kernel::new(0);
        let lower = kernel.create_thread(thread_info(20, -2))?;
        let high = kernel.create_thread(thread_info(5, -2))?;
        kernel.start_thread(lower)?;
        kernel.start_thread(high)?;
        assert_eq!(kernel.schedule_next()?, Some(high));
        assert_eq!(kernel.thread(high)?.state(), ThreadState::Running);
        assert_eq!(kernel.schedule_next()?, Some(high));
        Ok(())
    }

    #[test]
    fn sleep_wakes_only_after_deadline() -> Result<(), Box<dyn Error>> {
        let mut kernel = Kernel::new(0);
        let first = kernel.create_thread(thread_info(5, -2))?;
        let second = kernel.create_thread(thread_info(10, -2))?;
        kernel.start_thread(first)?;
        kernel.start_thread(second)?;
        assert_eq!(kernel.schedule_next()?, Some(first));

        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(0, 100)?;
        assert!(matches!(
            kernel.dispatch_svc(SVC_SLEEP_THREAD, &mut cpu)?,
            super::SvcAction::Reschedule
        ));
        assert_eq!(
            kernel.thread(first)?.state(),
            ThreadState::Waiting(WaitReason::Sleep)
        );
        assert_eq!(kernel.current_thread(), Some(second));
        assert!(kernel.advance_time(99)?.is_empty());
        assert_eq!(kernel.advance_time(100)?, vec![first]);
        assert_eq!(kernel.thread(first)?.state(), ThreadState::Runnable);
        Ok(())
    }

    #[test]
    fn svc_create_start_get_and_set_priority() -> Result<(), Box<dyn Error>> {
        let mut kernel = Kernel::new(0);
        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(1, 0x1000)?;
        cpu.set_register(2, 0xCAFE)?;
        cpu.set_register(3, 0x8000)?;
        cpu.set_register(4, 12)?;
        cpu.set_register(5, u64::MAX - 1)?; // -2: process default affinity
        kernel.dispatch_svc(SVC_CREATE_THREAD, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(0));
        let raw_handle = cpu.register(1).unwrap_or_default() as u32;
        let handle = ThreadHandle(raw_handle);
        assert_eq!(kernel.thread(handle)?.argument(), 0xCAFE);

        cpu.set_register(0, u64::from(raw_handle))?;
        kernel.dispatch_svc(SVC_START_THREAD, &mut cpu)?;
        cpu.set_register(1, u64::from(raw_handle))?;
        kernel.dispatch_svc(SVC_GET_THREAD_PRIORITY, &mut cpu)?;
        assert_eq!(cpu.register(1), Some(12));

        cpu.set_register(0, u64::from(raw_handle))?;
        cpu.set_register(1, 3)?;
        kernel.dispatch_svc(SVC_SET_THREAD_PRIORITY, &mut cpu)?;
        assert_eq!(kernel.get_thread_priority(handle)?, 3);
        Ok(())
    }

    #[test]
    fn exit_thread_marks_state_terminated() -> Result<(), Box<dyn Error>> {
        let mut kernel = Kernel::new(0);
        let handle = kernel.create_thread(thread_info(5, -2))?;
        kernel.start_thread(handle)?;
        assert_eq!(kernel.schedule_next()?, Some(handle));
        let mut cpu = Aarch64Cpu::new(0);
        kernel.dispatch_svc(SVC_EXIT_THREAD, &mut cpu)?;
        assert_eq!(kernel.thread(handle)?.state(), ThreadState::Terminated);
        assert_eq!(kernel.current_thread(), None);
        Ok(())
    }

    #[test]
    fn guest_svc_instruction_reaches_kernel_dispatcher() -> Result<(), Box<dyn Error>> {
        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(0, 0xD400_0001 | (0x10 << 5))?; // SVC #GetCurrentProcessorNumber
        let mut kernel = Kernel::new(2);
        let mut cpu = Aarch64Cpu::new(0);

        assert_eq!(
            kernel.step_guest(&mut cpu, &mut memory)?,
            super::SvcAction::Returned
        );
        assert_eq!(cpu.register(0), Some(2));
        assert_eq!(cpu.pc(), 4);
        Ok(())
    }

    #[test]
    fn rejects_invalid_thread_parameters() {
        let mut kernel = Kernel::default();
        assert!(matches!(
            kernel.create_thread(ThreadCreateInfo {
                entry_pc: 0x1002,
                argument: 0,
                stack_top: 0x8000,
                priority: 1,
                processor_id: -2,
            }),
            Err(KernelError::MisalignedEntry { .. })
        ));
    }

    #[test]
    fn arbitrate_lock_waits_until_unlock_hands_off_the_mutex() -> Result<(), Box<dyn Error>> {
        use super::{ARBITRATION_WAITERS_BIT, SVC_ARBITRATE_LOCK, SVC_ARBITRATE_UNLOCK};

        let mut kernel = Kernel::new(0);
        let owner = kernel.create_thread(thread_info(5, -2))?;
        kernel.start_thread(owner)?;
        assert_eq!(kernel.schedule_next()?, Some(owner));

        let waiter = kernel.create_thread(thread_info(1, -2))?;
        kernel.start_thread(waiter)?;
        assert_eq!(kernel.yield_current()?, Some(waiter));

        let address = 0x100;
        let self_tag = waiter.raw();
        let wait_tag = owner.raw();
        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(address, wait_tag | ARBITRATION_WAITERS_BIT)?;
        let mut waiter_cpu = Aarch64Cpu::new(0);
        waiter_cpu.set_register(0, u64::from(wait_tag))?;
        waiter_cpu.set_register(1, address)?;
        waiter_cpu.set_register(2, u64::from(self_tag))?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(SVC_ARBITRATE_LOCK, &mut waiter_cpu, &mut memory,)?,
            SvcAction::Reschedule
        );
        assert_eq!(
            kernel.thread(waiter)?.state(),
            ThreadState::Waiting(WaitReason::Arbitration(address))
        );
        assert_eq!(kernel.current_thread(), Some(owner));

        memory.write_u32(address, 0)?;
        let mut owner_cpu = Aarch64Cpu::new(0);
        owner_cpu.set_register(0, address)?;
        kernel.dispatch_svc_with_memory(SVC_ARBITRATE_UNLOCK, &mut owner_cpu, &mut memory)?;
        assert_eq!(memory.read_u32(address)?, self_tag);

        assert_eq!(kernel.yield_current()?, Some(waiter));
        memory.write_u32(0, 0xD503_201F)?;
        kernel.step_guest(&mut waiter_cpu, &mut memory)?;
        assert_eq!(waiter_cpu.register(0), Some(0));
        assert_eq!(kernel.thread(waiter)?.state(), ThreadState::Running);
        Ok(())
    }

    #[test]
    fn arbitrate_lock_translates_invalid_guest_address_to_result_code() -> Result<(), Box<dyn Error>>
    {
        use super::{RESULT_INVALID_ADDRESS, SVC_ARBITRATE_LOCK};

        let mut kernel = Kernel::new(0);
        let thread = kernel.create_thread(thread_info(5, -2))?;
        kernel.start_thread(thread)?;
        kernel.schedule_next()?;
        let mut memory = GuestMemory::try_new(0x100)?;
        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(0, 0x1234)?;
        cpu.set_register(1, 0x200)?;
        cpu.set_register(2, 0x5678)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(SVC_ARBITRATE_LOCK, &mut cpu, &mut memory)?,
            SvcAction::Returned
        );
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_INVALID_ADDRESS)));
        assert_eq!(kernel.current_thread(), Some(thread));
        Ok(())
    }

    #[test]
    fn process_wide_key_signal_wakes_waiter_after_mutex_reacquisition() -> Result<(), Box<dyn Error>>
    {
        use super::{
            RESULT_SUCCESS, SVC_SIGNAL_PROCESS_WIDE_KEY, SVC_WAIT_PROCESS_WIDE_KEY_ATOMIC,
        };

        let mut kernel = Kernel::new(0);
        let signaler = kernel.create_thread(thread_info(5, -2))?;
        kernel.start_thread(signaler)?;
        assert_eq!(kernel.schedule_next()?, Some(signaler));
        let waiter = kernel.create_thread(thread_info(1, -2))?;
        kernel.start_thread(waiter)?;
        assert_eq!(kernel.yield_current()?, Some(waiter));

        let mutex_address = 0x100;
        let key_address = 0x104;
        let tag = 0x8000_0000 | waiter.raw();
        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(mutex_address, tag)?;
        memory.write_u32(key_address, 0)?;

        let mut waiter_cpu = Aarch64Cpu::new(0);
        waiter_cpu.set_register(0, key_address)?;
        waiter_cpu.set_register(1, mutex_address)?;
        waiter_cpu.set_register(2, u64::from(tag))?;
        waiter_cpu.set_register(3, u64::MAX)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_WAIT_PROCESS_WIDE_KEY_ATOMIC,
                &mut waiter_cpu,
                &mut memory,
            )?,
            SvcAction::Reschedule
        );
        assert_eq!(memory.read_u32(key_address)?, 0);
        assert_eq!(memory.read_u32(mutex_address)?, 0);
        assert_eq!(
            kernel.thread(waiter)?.state(),
            ThreadState::Waiting(WaitReason::ProcessWideKey(key_address))
        );
        assert_eq!(kernel.current_thread(), Some(signaler));

        let mut signaler_cpu = Aarch64Cpu::new(0);
        signaler_cpu.set_register(0, key_address)?;
        signaler_cpu.set_register(1, u64::MAX)?; // count <= 0 wakes all
        kernel.dispatch_svc_with_memory(
            SVC_SIGNAL_PROCESS_WIDE_KEY,
            &mut signaler_cpu,
            &mut memory,
        )?;
        assert_eq!(signaler_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        assert_eq!(memory.read_u32(mutex_address)?, tag);
        assert_eq!(kernel.yield_current()?, Some(waiter));

        memory.write_u32(0, 0xD503_201F)?;
        kernel.step_guest(&mut waiter_cpu, &mut memory)?;
        assert_eq!(waiter_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        Ok(())
    }

    #[test]
    fn process_wide_key_timeout_reacquires_mutex_before_returning_timeout()
    -> Result<(), Box<dyn Error>> {
        use super::{RESULT_TIMEOUT, SVC_WAIT_PROCESS_WIDE_KEY_ATOMIC};

        let mut kernel = Kernel::new(0);
        let signaler = kernel.create_thread(thread_info(5, -2))?;
        kernel.start_thread(signaler)?;
        assert_eq!(kernel.schedule_next()?, Some(signaler));
        let waiter = kernel.create_thread(thread_info(1, -2))?;
        kernel.start_thread(waiter)?;
        assert_eq!(kernel.yield_current()?, Some(waiter));

        let mutex_address = 0x100;
        let key_address = 0x104;
        let tag = 0x8000_0000 | waiter.raw();
        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(mutex_address, tag)?;
        memory.write_u32(key_address, 0)?;

        let mut waiter_cpu = Aarch64Cpu::new(0);
        waiter_cpu.set_register(0, key_address)?;
        waiter_cpu.set_register(1, mutex_address)?;
        waiter_cpu.set_register(2, u64::from(tag))?;
        waiter_cpu.set_register(3, 100)?;
        kernel.dispatch_svc_with_memory(
            SVC_WAIT_PROCESS_WIDE_KEY_ATOMIC,
            &mut waiter_cpu,
            &mut memory,
        )?;
        assert_eq!(kernel.current_thread(), Some(signaler));

        kernel.advance_time_with_memory(100, &mut memory)?;
        assert_eq!(memory.read_u32(mutex_address)?, tag);
        assert_eq!(kernel.yield_current()?, Some(waiter));
        memory.write_u32(0, 0xD503_201F)?;
        kernel.step_guest(&mut waiter_cpu, &mut memory)?;
        assert_eq!(waiter_cpu.register(0), Some(u64::from(RESULT_TIMEOUT)));
        Ok(())
    }

    #[test]
    fn map_memory_svc_maps_shared_frames_and_unmap_restores_source() -> Result<(), Box<dyn Error>> {
        use super::{SVC_MAP_MEMORY, SVC_UNMAP_MEMORY};

        let mut kernel = Kernel::new(0);
        let mut memory = GuestMemory::try_new(0x20_000)?;
        let source = 0x1000;
        let destination = 0x8000;
        memory.reserve_memory_state(source, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        memory.write_u32(source, 0x1234_5678)?;
        let mut cpu = Aarch64Cpu::new(0);

        cpu.set_register(0, destination)?;
        cpu.set_register(1, source)?;
        cpu.set_register(2, 0x1000)?;
        kernel.dispatch_svc_with_memory(SVC_MAP_MEMORY, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(memory.read_u32(destination)?, 0x1234_5678);

        memory.write_u32(destination, 0xCAFE_BABE)?;
        cpu.set_register(0, destination)?;
        kernel.dispatch_svc_with_memory(SVC_UNMAP_MEMORY, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(memory.read_u32(source)?, 0xCAFE_BABE);
        assert_eq!(memory.read_u32(destination)?, 0);
        Ok(())
    }

    #[test]
    fn heap_and_memory_svc_calls_update_guest_memory_metadata() -> Result<(), Box<dyn Error>> {
        use super::{
            SVC_QUERY_MEMORY, SVC_SET_HEAP_SIZE, SVC_SET_MEMORY_ATTRIBUTE,
            SVC_SET_MEMORY_PERMISSION,
        };

        use switch1_memory::{GuestMemoryLayout, MemoryRange};

        let mut kernel = Kernel::new(0);
        let layout = GuestMemoryLayout {
            process_id: None,
            heap_region: Some(MemoryRange {
                base_address: super::DEFAULT_HEAP_BASE,
                size: 0x20_0000,
            }),
            stack_region: None,
            alias_region: None,
        };
        let mut memory = GuestMemory::try_new_with_layout(0x2000_0000, layout)?;
        let mut cpu = Aarch64Cpu::new(0);

        cpu.set_register(1, 0x20_0000)?;
        kernel.dispatch_svc_with_memory(SVC_SET_HEAP_SIZE, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(cpu.register(1), Some(super::DEFAULT_HEAP_BASE));

        cpu.set_register(0, super::DEFAULT_HEAP_BASE)?;
        cpu.set_register(1, 0x1000)?;
        cpu.set_register(2, 1)?; // Read-only.
        kernel.dispatch_svc_with_memory(SVC_SET_MEMORY_PERMISSION, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(0));

        cpu.set_register(0, super::DEFAULT_HEAP_BASE)?;
        cpu.set_register(1, 0x1000)?;
        cpu.set_register(2, 0x08)?;
        cpu.set_register(3, 0x08)?;
        kernel.dispatch_svc_with_memory(SVC_SET_MEMORY_ATTRIBUTE, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(0));

        cpu.set_register(0, 0x2000)?;
        cpu.set_register(2, super::DEFAULT_HEAP_BASE)?;
        kernel.dispatch_svc_with_memory(SVC_QUERY_MEMORY, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(0));

        let mut info = [0_u8; 0x28];
        memory.read(0x2000, &mut info)?;
        assert_eq!(
            u64::from_le_bytes(info[0..8].try_into()?),
            super::DEFAULT_HEAP_BASE
        );
        assert_eq!(u64::from_le_bytes(info[8..16].try_into()?), 0x1000);
        assert_eq!(u32::from_le_bytes(info[16..20].try_into()?), 0x05);
        let mut page_info = [0_u8; 4];
        memory.read(0x1000, &mut page_info)?;
        assert_eq!(page_info, [0; 4]);
        assert_eq!(u32::from_le_bytes(info[20..24].try_into()?), 0x08);
        assert_eq!(u32::from_le_bytes(info[24..28].try_into()?), 1);
        Ok(())
    }

    #[test]
    fn wait_synchronization_blocks_signals_and_resumes_with_handle_index()
    -> Result<(), Box<dyn Error>> {
        use super::{RESULT_SUCCESS, SVC_WAIT_SYNCHRONIZATION, SvcAction};

        let mut kernel = Kernel::new(0);
        let thread = kernel.create_thread(thread_info(5, -2))?;
        let event = kernel.create_event(EventResetMode::Auto)?;
        kernel.start_thread(thread)?;
        assert_eq!(kernel.schedule_next()?, Some(thread));

        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(0, 0xD503_201F)?; // NOP for resumed thread
        memory.write_u32(0x100, event.raw())?;

        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(1, 0x100)?;
        cpu.set_register(2, 1)?;
        cpu.set_register(3, u64::MAX)?; // Infinite wait
        assert_eq!(
            kernel.dispatch_svc_with_memory(SVC_WAIT_SYNCHRONIZATION, &mut cpu, &mut memory)?,
            SvcAction::Reschedule
        );
        assert_eq!(
            kernel.thread(thread)?.state(),
            ThreadState::Waiting(WaitReason::Synchronization)
        );
        assert_eq!(kernel.current_thread(), None);

        kernel.signal_event(EventHandle(event.raw()))?;
        assert_eq!(kernel.thread(thread)?.state(), ThreadState::Runnable);
        assert_eq!(kernel.schedule_next()?, Some(thread));

        kernel.step_guest(&mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        assert_eq!(cpu.register(1), Some(0));
        assert_eq!(kernel.thread(thread)?.state(), ThreadState::Running);
        Ok(())
    }

    #[test]
    fn wait_synchronization_reports_zero_timeout_and_invalid_handles() -> Result<(), Box<dyn Error>>
    {
        use super::{RESULT_INVALID_HANDLE, RESULT_TIMEOUT, SVC_WAIT_SYNCHRONIZATION};

        let mut kernel = Kernel::new(0);
        let thread = kernel.create_thread(thread_info(5, -2))?;
        kernel.start_thread(thread)?;
        kernel.schedule_next()?;
        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(0x100, 0xDEAD_BEEF)?;
        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(1, 0x100)?;
        cpu.set_register(2, 1)?;
        cpu.set_register(3, 0)?;
        kernel.dispatch_svc_with_memory(SVC_WAIT_SYNCHRONIZATION, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_INVALID_HANDLE)));

        cpu.set_register(2, 0)?;
        kernel.dispatch_svc_with_memory(SVC_WAIT_SYNCHRONIZATION, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_TIMEOUT)));
        Ok(())
    }

    #[test]
    fn mutex_hands_off_to_oldest_waiter() -> Result<(), Box<dyn Error>> {
        let a = ThreadHandle(1);
        let b = ThreadHandle(2);
        let c = ThreadHandle(3);
        let mut mutex = KernelMutex::default();
        assert_eq!(mutex.acquire(a)?, MutexAcquire::Acquired);
        assert_eq!(mutex.acquire(b)?, MutexAcquire::Queued);
        assert_eq!(mutex.acquire(c)?, MutexAcquire::Queued);
        assert_eq!(mutex.release(a)?, Some(b));
        assert_eq!(mutex.owner(), Some(b));
        assert_eq!(mutex.release(b)?, Some(c));
        Ok(())
    }

    #[test]
    fn auto_event_wakes_one_and_consumes_signal() -> Result<(), Box<dyn Error>> {
        let a = ThreadHandle(1);
        let b = ThreadHandle(2);
        let mut event = KernelEvent::new(EventResetMode::Auto);
        assert_eq!(event.wait(a)?, EventWait::Queued);
        assert_eq!(event.wait(b)?, EventWait::Queued);
        assert_eq!(event.signal()?, vec![a]);
        assert!(!event.is_signaled());
        assert_eq!(event.signal()?, vec![b]);
        Ok(())
    }

    #[test]
    fn cancel_synchronization_interrupts_a_blocked_waiter() -> Result<(), Box<dyn Error>> {
        use super::{
            EventResetMode, Kernel, RESULT_INTERRUPTED, SVC_CANCEL_SYNCHRONIZATION,
            SVC_WAIT_SYNCHRONIZATION, SvcAction,
        };

        let mut kernel = Kernel::new(0);
        let waiter = kernel.create_thread(thread_info(5, -2))?;
        let canceller = kernel.create_thread(thread_info(10, -2))?;
        let event = kernel.create_event(EventResetMode::Auto)?;
        kernel.start_thread(waiter)?;
        kernel.start_thread(canceller)?;
        assert_eq!(kernel.schedule_next()?, Some(waiter));

        let mut memory = GuestMemory::try_new(0x1000)?;
        memory.write_u32(0x100, event.raw())?;
        memory.write_u32(0, 0xD503_201F)?;
        let mut waiter_cpu = Aarch64Cpu::new(0);
        waiter_cpu.set_register(1, 0x100)?;
        waiter_cpu.set_register(2, 1)?;
        waiter_cpu.set_register(3, u64::MAX)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_WAIT_SYNCHRONIZATION,
                &mut waiter_cpu,
                &mut memory,
            )?,
            SvcAction::Reschedule
        );
        assert_eq!(kernel.current_thread(), Some(canceller));

        let mut cancel_cpu = Aarch64Cpu::new(0);
        cancel_cpu.set_register(0, u64::from(waiter.raw()))?;
        kernel.dispatch_svc(SVC_CANCEL_SYNCHRONIZATION, &mut cancel_cpu)?;
        assert_eq!(cancel_cpu.register(0), Some(0));
        assert_eq!(kernel.thread(waiter)?.state(), ThreadState::Runnable);

        assert_eq!(kernel.schedule_next()?, Some(waiter));
        kernel.step_guest(&mut waiter_cpu, &mut memory)?;
        assert_eq!(waiter_cpu.register(0), Some(u64::from(RESULT_INTERRUPTED)));

        // Cancellation must also remove the waiter from the actual event queue.
        assert!(
            kernel
                .events
                .get(&event)
                .is_some_and(|event| !event.waiters.contains(&waiter))
        );
        Ok(())
    }

    #[test]
    fn cancel_synchronization_sets_a_flag_for_the_next_wait() -> Result<(), Box<dyn Error>> {
        use super::{RESULT_INTERRUPTED, SVC_CANCEL_SYNCHRONIZATION, SVC_WAIT_SYNCHRONIZATION};

        let mut kernel = Kernel::new(0);
        let thread = kernel.create_thread(thread_info(5, -2))?;
        kernel.start_thread(thread)?;
        kernel.schedule_next()?;

        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(0, u64::from(thread.raw()))?;
        kernel.dispatch_svc(SVC_CANCEL_SYNCHRONIZATION, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(0));

        let mut memory = GuestMemory::try_new(0x1000)?;
        cpu.set_register(1, 0)?;
        cpu.set_register(2, 0)?;
        cpu.set_register(3, u64::MAX)?;
        kernel.dispatch_svc_with_memory(SVC_WAIT_SYNCHRONIZATION, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_INTERRUPTED)));
        assert_eq!(kernel.current_thread(), Some(thread));
        Ok(())
    }

    #[test]
    fn manual_event_wakes_all_and_stays_signaled() -> Result<(), Box<dyn Error>> {
        let a = ThreadHandle(1);
        let b = ThreadHandle(2);
        let mut event = KernelEvent::new(EventResetMode::Manual);
        event.wait(a)?;
        event.wait(b)?;
        assert_eq!(event.signal()?, vec![a, b]);
        assert!(event.is_signaled());
        assert_eq!(event.wait(a)?, EventWait::Signaled);
        event.clear();
        assert!(!event.is_signaled());
        Ok(())
    }
    #[test]
    fn shared_memory_svc_create_map_and_unmap_round_trip() -> Result<(), Box<dyn Error>> {
        use super::{
            MemoryHandle, RESULT_INVALID_HANDLE, RESULT_INVALID_STATE, SVC_CLOSE_HANDLE,
            SVC_CREATE_SHARED_MEMORY, SVC_MAP_SHARED_MEMORY, SVC_UNMAP_SHARED_MEMORY,
        };
        let mut kernel = Kernel::new(0);
        let mut memory = GuestMemory::try_new(0x20_000)?;
        let mut cpu = Aarch64Cpu::new(0);
        let mapped_address = 0x8000;

        // CreateSharedMemory returns its object handle in W1, not through a pointer.
        cpu.set_register(1, 0x1000)?;
        cpu.set_register(2, 3)?;
        cpu.set_register(3, 1)?;
        kernel.dispatch_svc(SVC_CREATE_SHARED_MEMORY, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(0));
        let raw_handle = cpu.register(1).unwrap_or_default() as u32;
        assert_ne!(raw_handle, 0);
        let handle = MemoryHandle(raw_handle);
        assert_eq!(kernel.memory_pool_usage().application_bytes, 0x1000);

        cpu.set_register(0, u64::from(raw_handle))?;
        cpu.set_register(1, mapped_address)?;
        cpu.set_register(2, 0x1000)?;
        cpu.set_register(3, 3)?; // creator's local permission mask
        kernel.dispatch_svc_with_memory(SVC_MAP_SHARED_MEMORY, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(0));
        // Owner mappings alias already-owned backing and do not reserve it twice.
        assert_eq!(kernel.memory_pool_usage().application_bytes, 0x1000);
        assert!(memory.query_region(mapped_address)?.is_shared_memory);
        memory.write_u32(mapped_address, 0x1234_5678)?;
        assert_eq!(memory.read_u32(mapped_address)?, 0x1234_5678);
        assert_eq!(
            kernel.shared_memory(handle).map(|object| object.size()),
            Some(0x1000)
        );

        // Keep the handle alive until its mapping is removed.
        cpu.set_register(0, u64::from(raw_handle))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_INVALID_STATE)));

        cpu.set_register(0, u64::from(raw_handle))?;
        cpu.set_register(1, mapped_address)?;
        cpu.set_register(2, 0x1000)?;
        kernel.dispatch_svc_with_memory(SVC_UNMAP_SHARED_MEMORY, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(kernel.memory_pool_usage().application_bytes, 0x1000);
        assert!(!memory.query_region(mapped_address)?.is_shared_memory);

        cpu.set_register(0, u64::from(raw_handle))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(0));
        assert!(kernel.shared_memory(handle).is_none());
        assert_eq!(kernel.memory_pool_usage().application_bytes, 0);

        cpu.set_register(0, u64::MAX)?;
        cpu.set_register(1, mapped_address)?;
        cpu.set_register(2, 0x1000)?;
        kernel.dispatch_svc_with_memory(SVC_MAP_SHARED_MEMORY, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_INVALID_HANDLE)));
        Ok(())
    }

    #[test]
    fn create_transfer_memory_svc_returns_a_live_handle() -> Result<(), Box<dyn Error>> {
        use super::{
            MemoryHandle, RESULT_INVALID_STATE, SVC_CLOSE_HANDLE, SVC_CREATE_TRANSFER_MEMORY,
            SVC_MAP_TRANSFER_MEMORY, SVC_UNMAP_TRANSFER_MEMORY,
        };
        use switch1_memory::MemoryPermissions;

        let mut kernel = Kernel::new(0);
        let mut memory = GuestMemory::try_new(0x10_000)?;
        let source = 0x2000;
        memory.reserve_memory_state(source, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        memory.write_u32(source, 0xCAFE_BABE)?;

        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(1, source)?;
        cpu.set_register(2, 0x1000)?;
        cpu.set_register(3, u64::from(MemoryPermissions::READ.bits()))?;
        kernel.dispatch_svc_with_memory(SVC_CREATE_TRANSFER_MEMORY, &mut cpu, &mut memory)?;

        assert_eq!(cpu.register(0), Some(0));
        let raw_handle = cpu.register(1).unwrap_or_default() as u32;
        assert_ne!(raw_handle, 0);
        let object = kernel
            .transfer_memory(MemoryHandle(raw_handle))
            .ok_or_else(|| std::io::Error::other("transfer-memory handle was not registered"))?;
        assert_eq!(object.size(), 0x1000);
        assert_eq!(object.backing_pages(), 1);
        assert_eq!(object.permissions(), MemoryPermissions::READ);
        let protected = memory.query_region(source)?;
        assert!(protected.is_transfer_memory);
        assert_eq!(protected.permissions, MemoryPermissions::READ);
        assert_eq!(protected.attributes & 1, 1);
        assert_eq!(memory.read_u32(source)?, 0xCAFE_BABE);

        // MapTransferMemory requires the same size and permission mask.
        let mapped_address = 0x6000;
        cpu.set_register(0, u64::from(raw_handle))?;
        cpu.set_register(1, mapped_address)?;
        cpu.set_register(2, 0x1000)?;
        cpu.set_register(3, u64::from(MemoryPermissions::READ.bits()))?;
        kernel.dispatch_svc_with_memory(SVC_MAP_TRANSFER_MEMORY, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(0));
        assert!(memory.query_region(mapped_address)?.is_transfer_memory);
        assert_eq!(memory.read_u32(mapped_address)?, 0xCAFE_BABE);

        cpu.set_register(0, u64::from(raw_handle))?;
        kernel.dispatch_svc_with_memory(SVC_CLOSE_HANDLE, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_INVALID_STATE)));

        cpu.set_register(0, u64::from(raw_handle))?;
        cpu.set_register(1, mapped_address)?;
        cpu.set_register(2, 0x1000)?;
        kernel.dispatch_svc_with_memory(SVC_UNMAP_TRANSFER_MEMORY, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(0));
        assert!(!memory.query_region(mapped_address)?.is_transfer_memory);

        cpu.set_register(0, u64::from(raw_handle))?;
        kernel.dispatch_svc_with_memory(SVC_CLOSE_HANDLE, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(0));
        let restored = memory.query_region(source)?;
        assert!(!restored.is_transfer_memory);
        assert_eq!(restored.permissions, MemoryPermissions::ALL);
        assert_eq!(restored.attributes & 1, 0);
        assert!(kernel.transfer_memory(MemoryHandle(raw_handle)).is_none());
        Ok(())
    }
    #[test]
    fn process_heaps_use_loader_supplied_regions_and_are_accounted_independently()
    -> Result<(), Box<dyn Error>> {
        use super::{ProcessId, SVC_SET_HEAP_SIZE};
        use switch1_memory::{GuestMemoryLayout, MEMORY_STATE_HEAP, MemoryRange};

        let owner =
            ProcessId::new(1).ok_or_else(|| std::io::Error::other("invalid owner process id"))?;
        let receiver = ProcessId::new(2)
            .ok_or_else(|| std::io::Error::other("invalid receiver process id"))?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(receiver, 0x20_0000)?;

        let owner_layout = GuestMemoryLayout {
            process_id: Some(owner.raw()),
            heap_region: Some(MemoryRange {
                base_address: 0x20_0000,
                size: 0x20_0000,
            }),
            stack_region: None,
            alias_region: None,
        };
        let receiver_layout = GuestMemoryLayout {
            process_id: Some(receiver.raw()),
            heap_region: Some(MemoryRange {
                base_address: 0x40_0000,
                size: 0x20_0000,
            }),
            stack_region: None,
            alias_region: None,
        };
        let mut owner_memory = GuestMemory::try_new_with_layout(0x80_0000, owner_layout)?;
        let mut receiver_memory = GuestMemory::try_new_with_layout(0x80_0000, receiver_layout)?;
        let mut cpu = Aarch64Cpu::new(0);

        cpu.set_register(1, 0x20_0000)?;
        kernel.dispatch_svc_with_memory_for_process(
            owner,
            SVC_SET_HEAP_SIZE,
            &mut cpu,
            &mut owner_memory,
        )?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(cpu.register(1), Some(0x20_0000));
        assert_eq!(kernel.process(owner)?.heap(), (0x20_0000, 0x20_0000));
        assert_eq!(kernel.process(owner)?.memory_usage_bytes(), 0x20_0000);
        assert_eq!(kernel.memory_pool_usage().application_bytes, 0x20_0000);
        assert_eq!(
            owner_memory.query_region(0x20_0000)?.memory_state,
            MEMORY_STATE_HEAP
        );

        cpu.set_register(1, 0x20_0000)?;
        kernel.dispatch_svc_with_memory_for_process(
            receiver,
            SVC_SET_HEAP_SIZE,
            &mut cpu,
            &mut receiver_memory,
        )?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(cpu.register(1), Some(0x40_0000));
        assert_eq!(kernel.process(receiver)?.heap(), (0x40_0000, 0x20_0000));
        assert_eq!(kernel.process(receiver)?.memory_usage_bytes(), 0x20_0000);
        assert_eq!(kernel.memory_pool_usage().application_bytes, 0x40_0000);
        assert_eq!(
            receiver_memory.query_region(0x40_0000)?.memory_state,
            MEMORY_STATE_HEAP
        );

        // Shrinking one process's heap must not mutate the other process's layout or quota.
        cpu.set_register(1, 0)?;
        kernel.dispatch_svc_with_memory_for_process(
            owner,
            SVC_SET_HEAP_SIZE,
            &mut cpu,
            &mut owner_memory,
        )?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(kernel.process(owner)?.memory_usage_bytes(), 0);
        assert_eq!(owner_memory.query_region(0x20_0000)?.memory_state, 0);
        assert_eq!(kernel.process(receiver)?.memory_usage_bytes(), 0x20_0000);
        assert_eq!(kernel.memory_pool_usage().application_bytes, 0x20_0000);
        assert_eq!(
            receiver_memory.query_region(0x40_0000)?.memory_state,
            MEMORY_STATE_HEAP
        );
        Ok(())
    }

    #[test]
    fn process_destruction_requires_empty_memory_handles_mappings_and_heap()
    -> Result<(), Box<dyn Error>> {
        use super::{ProcessId, SVC_CLOSE_HANDLE, SVC_CREATE_SHARED_MEMORY};
        use switch1_memory::PAGE_SIZE;

        let process =
            ProcessId::new(2).ok_or_else(|| std::io::Error::other("invalid process id"))?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(process, (PAGE_SIZE * 2) as u64)?;
        let mut cpu = Aarch64Cpu::new(0);

        cpu.set_register(1, PAGE_SIZE as u64)?;
        cpu.set_register(2, 3)?;
        cpu.set_register(3, 1)?;
        kernel.dispatch_svc_for_process(process, SVC_CREATE_SHARED_MEMORY, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(0));
        let handle = cpu.register(1).unwrap_or_default() as u32;
        assert!(matches!(
            kernel.destroy_process(process),
            Err(KernelError::ProcessBusy { .. })
        ));

        cpu.set_register(0, u64::from(handle))?;
        kernel.dispatch_svc_for_process(process, SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(0));
        kernel.destroy_process(process)?;
        assert!(matches!(
            kernel.process(process),
            Err(KernelError::InvalidProcessId { .. })
        ));
        Ok(())
    }

    #[test]
    fn shared_memory_owner_quota_lives_until_the_last_remote_handle_closes()
    -> Result<(), Box<dyn Error>> {
        use super::{MemoryHandle, ProcessId, SVC_CLOSE_HANDLE, SVC_CREATE_SHARED_MEMORY};
        use switch1_memory::PAGE_SIZE;

        let owner =
            ProcessId::new(1).ok_or_else(|| std::io::Error::other("invalid owner process id"))?;
        let receiver = ProcessId::new(2)
            .ok_or_else(|| std::io::Error::other("invalid receiver process id"))?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(receiver, PAGE_SIZE as u64)?;
        let mut cpu = Aarch64Cpu::new(0);

        cpu.set_register(1, PAGE_SIZE as u64)?;
        cpu.set_register(2, 3)?;
        cpu.set_register(3, 1)?;
        kernel.dispatch_svc_for_process(owner, SVC_CREATE_SHARED_MEMORY, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(0));
        let owner_handle = MemoryHandle(cpu.register(1).unwrap_or_default() as u32);
        let receiver_handle = kernel.duplicate_memory_handle(owner, receiver, owner_handle)?;
        assert_eq!(
            kernel.memory_pool_usage().application_bytes,
            PAGE_SIZE as u64
        );

        cpu.set_register(0, u64::from(owner_handle.raw()))?;
        kernel.dispatch_svc_for_process(owner, SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(kernel.process(owner)?.memory_handle_count(), 0);
        assert_eq!(
            kernel.process(owner)?.memory_usage_bytes(),
            PAGE_SIZE as u64
        );
        assert_eq!(
            kernel.memory_pool_usage().application_bytes,
            PAGE_SIZE as u64
        );
        assert!(kernel.shared_memory(owner_handle).is_none());

        kernel.set_current_process(receiver)?;
        assert!(kernel.shared_memory(receiver_handle).is_some());
        assert!(matches!(
            kernel.destroy_process(owner),
            Err(KernelError::ProcessBusy { .. })
        ));

        cpu.set_register(0, u64::from(receiver_handle.raw()))?;
        kernel.dispatch_svc_for_process(receiver, SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(kernel.process(owner)?.memory_usage_bytes(), 0);
        assert_eq!(kernel.memory_pool_usage().application_bytes, 0);
        kernel.destroy_process(owner)?;
        assert!(matches!(
            kernel.process(owner),
            Err(KernelError::InvalidProcessId { .. })
        ));
        Ok(())
    }

    #[test]
    fn process_scoped_memory_svc_rejects_another_process_address_space()
    -> Result<(), Box<dyn Error>> {
        use super::{KernelError, ProcessId, SVC_SET_HEAP_SIZE};
        use switch1_memory::{GuestMemoryLayout, MemoryRange};

        let active =
            ProcessId::new(1).ok_or_else(|| std::io::Error::other("invalid active process id"))?;
        let actual =
            ProcessId::new(2).ok_or_else(|| std::io::Error::other("invalid actual process id"))?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(actual, 0x20_0000)?;
        let layout = GuestMemoryLayout {
            process_id: Some(actual.raw()),
            heap_region: Some(MemoryRange {
                base_address: 0x4000,
                size: 0x20_0000,
            }),
            stack_region: None,
            alias_region: None,
        };
        let mut memory = GuestMemory::try_new_with_layout(0x40_0000, layout)?;
        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(1, 0x20_0000)?;
        assert!(matches!(
            kernel.dispatch_svc_with_memory_for_process(
                active,
                SVC_SET_HEAP_SIZE,
                &mut cpu,
                &mut memory,
            ),
            Err(KernelError::AddressSpaceProcessMismatch {
                expected: 1,
                actual: 2
            })
        ));
        assert_eq!(kernel.process(active)?.heap().1, 0);
        assert_eq!(kernel.process(actual)?.heap().1, 0);
        Ok(())
    }

    #[test]
    fn heap_creation_requires_loader_supplied_region() -> Result<(), Box<dyn Error>> {
        use super::{RESULT_INVALID_MEMORY_STATE, SVC_SET_HEAP_SIZE};

        let mut kernel = Kernel::new(0);
        let mut memory = GuestMemory::try_new(0x2000_0000)?;
        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(1, 0x20_0000)?;
        kernel.dispatch_svc_with_memory(SVC_SET_HEAP_SIZE, &mut cpu, &mut memory)?;
        assert_eq!(
            cpu.register(0),
            Some(u64::from(RESULT_INVALID_MEMORY_STATE))
        );
        assert_eq!(kernel.heap().1, 0);
        Ok(())
    }

    #[test]
    fn shared_memory_handles_are_process_scoped_and_enforce_remote_rights()
    -> Result<(), Box<dyn Error>> {
        use super::{
            MemoryHandle, ProcessId, RESULT_INVALID_HANDLE, RESULT_INVALID_STATE, SVC_CLOSE_HANDLE,
            SVC_CREATE_SHARED_MEMORY, SVC_MAP_SHARED_MEMORY, SVC_UNMAP_SHARED_MEMORY,
        };
        use switch1_memory::{MEMORY_STATE_SHARED, MemoryPermissions, PAGE_SIZE};

        let owner =
            ProcessId::new(1).ok_or_else(|| std::io::Error::other("invalid owner process id"))?;
        let receiver = ProcessId::new(2)
            .ok_or_else(|| std::io::Error::other("invalid receiver process id"))?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(receiver, PAGE_SIZE as u64)?;
        let mut owner_memory = GuestMemory::try_new(0x20_000)?;
        let mut receiver_memory = GuestMemory::try_new(0x20_000)?;
        let mut cpu = Aarch64Cpu::new(0);

        // Owner has RW rights; duplicated remote handles are restricted to R.
        cpu.set_register(1, PAGE_SIZE as u64)?;
        cpu.set_register(
            2,
            u64::from(
                MemoryPermissions::from_bits(3)
                    .ok_or_else(|| std::io::Error::other("invalid RW permissions"))?
                    .bits(),
            ),
        )?;
        cpu.set_register(3, u64::from(MemoryPermissions::READ.bits()))?;
        kernel.dispatch_svc_for_process(owner, SVC_CREATE_SHARED_MEMORY, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(0));
        let owner_handle = MemoryHandle(cpu.register(1).unwrap_or_default() as u32);
        assert_ne!(owner_handle.raw(), 0);
        assert_eq!(
            kernel.process(owner)?.memory_usage_bytes(),
            PAGE_SIZE as u64
        );

        let receiver_handle = kernel.duplicate_memory_handle(owner, receiver, owner_handle)?;
        assert_ne!(owner_handle, receiver_handle);
        assert_eq!(kernel.process(receiver)?.memory_handle_count(), 1);

        cpu.set_register(0, u64::from(owner_handle.raw()))?;
        cpu.set_register(1, 0x8000)?;
        cpu.set_register(2, PAGE_SIZE as u64)?;
        cpu.set_register(3, 3)?;
        kernel.dispatch_svc_with_memory_for_process(
            owner,
            SVC_MAP_SHARED_MEMORY,
            &mut cpu,
            &mut owner_memory,
        )?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(
            owner_memory.query_region(0x8000)?.memory_state,
            MEMORY_STATE_SHARED
        );
        owner_memory.write_u32(0x8000, 0x1234_5678)?;

        // The sender's handle is not valid in the receiver's table.
        cpu.set_register(0, u64::from(owner_handle.raw()))?;
        cpu.set_register(1, 0xA000)?;
        cpu.set_register(2, PAGE_SIZE as u64)?;
        cpu.set_register(3, 1)?;
        kernel.dispatch_svc_with_memory_for_process(
            receiver,
            SVC_MAP_SHARED_MEMORY,
            &mut cpu,
            &mut receiver_memory,
        )?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_INVALID_HANDLE)));

        // A remote mapping cannot request rights omitted from the remote mask.
        cpu.set_register(0, u64::from(receiver_handle.raw()))?;
        cpu.set_register(1, 0xA000)?;
        cpu.set_register(2, PAGE_SIZE as u64)?;
        cpu.set_register(3, 3)?;
        kernel.dispatch_svc_with_memory_for_process(
            receiver,
            SVC_MAP_SHARED_MEMORY,
            &mut cpu,
            &mut receiver_memory,
        )?;
        assert_eq!(cpu.register(0), Some(0xD801));
        assert_eq!(kernel.process(receiver)?.memory_usage_bytes(), 0);

        // Mapping exactly the quota succeeds; a second mapping is rejected.
        cpu.set_register(0, u64::from(receiver_handle.raw()))?;
        cpu.set_register(1, 0xA000)?;
        cpu.set_register(2, PAGE_SIZE as u64)?;
        cpu.set_register(3, 1)?;
        kernel.dispatch_svc_with_memory_for_process(
            receiver,
            SVC_MAP_SHARED_MEMORY,
            &mut cpu,
            &mut receiver_memory,
        )?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(receiver_memory.read_u32(0xA000)?, 0x1234_5678);
        assert_eq!(
            kernel.process(receiver)?.memory_usage_bytes(),
            PAGE_SIZE as u64
        );
        assert_eq!(
            kernel.memory_pool_usage().application_bytes,
            (PAGE_SIZE * 2) as u64
        );
        assert_eq!(kernel.process(receiver)?.memory_mapping_count(), 1);

        cpu.set_register(0, u64::from(receiver_handle.raw()))?;
        cpu.set_register(1, 0xC000)?;
        cpu.set_register(2, PAGE_SIZE as u64)?;
        cpu.set_register(3, 1)?;
        kernel.dispatch_svc_with_memory_for_process(
            receiver,
            SVC_MAP_SHARED_MEMORY,
            &mut cpu,
            &mut receiver_memory,
        )?;
        // The second remote mapping exceeds this process's one-page memory quota.
        assert_eq!(
            cpu.register(0),
            Some(u64::from(super::RESULT_INVALID_MEMORY_STATE))
        );

        // A mapped process cannot close the only local handle needed to unmap.
        cpu.set_register(0, u64::from(receiver_handle.raw()))?;
        kernel.dispatch_svc_for_process(receiver, SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_INVALID_STATE)));

        cpu.set_register(0, u64::from(receiver_handle.raw()))?;
        cpu.set_register(1, 0xA000)?;
        cpu.set_register(2, PAGE_SIZE as u64)?;
        kernel.dispatch_svc_with_memory_for_process(
            receiver,
            SVC_UNMAP_SHARED_MEMORY,
            &mut cpu,
            &mut receiver_memory,
        )?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(kernel.process(receiver)?.memory_usage_bytes(), 0);
        assert_eq!(
            kernel.memory_pool_usage().application_bytes,
            PAGE_SIZE as u64
        );

        cpu.set_register(0, u64::from(receiver_handle.raw()))?;
        kernel.dispatch_svc_for_process(receiver, SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(kernel.process(receiver)?.memory_handle_count(), 0);

        cpu.set_register(0, u64::from(owner_handle.raw()))?;
        cpu.set_register(1, 0x8000)?;
        cpu.set_register(2, PAGE_SIZE as u64)?;
        kernel.dispatch_svc_with_memory_for_process(
            owner,
            SVC_UNMAP_SHARED_MEMORY,
            &mut cpu,
            &mut owner_memory,
        )?;
        assert_eq!(cpu.register(0), Some(0));
        cpu.set_register(0, u64::from(owner_handle.raw()))?;
        kernel.dispatch_svc_for_process(owner, SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(kernel.process(owner)?.memory_usage_bytes(), 0);
        assert_eq!(kernel.memory_pool_usage().application_bytes, 0);
        assert!(kernel.shared_memory(owner_handle).is_none());
        Ok(())
    }

    #[test]
    fn transfer_memory_handle_duplication_preserves_owner_until_remote_unmaps()
    -> Result<(), Box<dyn Error>> {
        use super::{
            MemoryHandle, ProcessId, RESULT_INVALID_STATE, SVC_CLOSE_HANDLE,
            SVC_CREATE_TRANSFER_MEMORY, SVC_MAP_TRANSFER_MEMORY, SVC_UNMAP_TRANSFER_MEMORY,
        };
        use switch1_memory::{MemoryPermissions, PAGE_SIZE};

        let owner =
            ProcessId::new(1).ok_or_else(|| std::io::Error::other("invalid owner process id"))?;
        let receiver = ProcessId::new(2)
            .ok_or_else(|| std::io::Error::other("invalid receiver process id"))?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(receiver, PAGE_SIZE as u64)?;
        let mut owner_memory = GuestMemory::try_new(0x20_000)?;
        let mut receiver_memory = GuestMemory::try_new(0x20_000)?;
        owner_memory.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        owner_memory.write_u32(0x2000, 0xCAFE_BABE)?;
        let mut cpu = Aarch64Cpu::new(0);

        cpu.set_register(1, 0x2000)?;
        cpu.set_register(2, PAGE_SIZE as u64)?;
        cpu.set_register(3, u64::from(MemoryPermissions::READ.bits()))?;
        kernel.dispatch_svc_with_memory_for_process(
            owner,
            SVC_CREATE_TRANSFER_MEMORY,
            &mut cpu,
            &mut owner_memory,
        )?;
        assert_eq!(cpu.register(0), Some(0));
        let owner_handle = MemoryHandle(cpu.register(1).unwrap_or_default() as u32);
        let receiver_handle = kernel.duplicate_memory_handle(owner, receiver, owner_handle)?;

        // The owner must retain a source-restoration handle while duplicates exist.
        cpu.set_register(0, u64::from(owner_handle.raw()))?;
        kernel.dispatch_svc_with_memory_for_process(
            owner,
            SVC_CLOSE_HANDLE,
            &mut cpu,
            &mut owner_memory,
        )?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_INVALID_STATE)));

        cpu.set_register(0, u64::from(receiver_handle.raw()))?;
        cpu.set_register(1, 0x8000)?;
        cpu.set_register(2, PAGE_SIZE as u64)?;
        cpu.set_register(3, u64::from(MemoryPermissions::READ.bits()))?;
        kernel.dispatch_svc_with_memory_for_process(
            receiver,
            SVC_MAP_TRANSFER_MEMORY,
            &mut cpu,
            &mut receiver_memory,
        )?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(receiver_memory.read_u32(0x8000)?, 0xCAFE_BABE);
        assert_eq!(
            kernel.process(receiver)?.memory_usage_bytes(),
            PAGE_SIZE as u64
        );

        cpu.set_register(0, u64::from(receiver_handle.raw()))?;
        kernel.dispatch_svc_for_process(receiver, SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_INVALID_STATE)));

        cpu.set_register(0, u64::from(receiver_handle.raw()))?;
        cpu.set_register(1, 0x8000)?;
        cpu.set_register(2, PAGE_SIZE as u64)?;
        kernel.dispatch_svc_with_memory_for_process(
            receiver,
            SVC_UNMAP_TRANSFER_MEMORY,
            &mut cpu,
            &mut receiver_memory,
        )?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(kernel.process(receiver)?.memory_usage_bytes(), 0);

        cpu.set_register(0, u64::from(receiver_handle.raw()))?;
        kernel.dispatch_svc_for_process(receiver, SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(0));

        cpu.set_register(0, u64::from(owner_handle.raw()))?;
        kernel.dispatch_svc_with_memory_for_process(
            owner,
            SVC_CLOSE_HANDLE,
            &mut cpu,
            &mut owner_memory,
        )?;
        assert_eq!(cpu.register(0), Some(0));
        assert_eq!(
            owner_memory.query_region(0x2000)?.permissions,
            MemoryPermissions::ALL
        );
        assert_eq!(owner_memory.query_region(0x2000)?.attributes & 1, 0);
        Ok(())
    }

    #[test]
    fn shared_memory_creation_obeys_per_process_resource_limit() -> Result<(), Box<dyn Error>> {
        use super::{ProcessId, RESULT_INVALID_MEMORY_STATE, SVC_CREATE_SHARED_MEMORY};
        use switch1_memory::PAGE_SIZE;

        let process =
            ProcessId::new(2).ok_or_else(|| std::io::Error::other("invalid process id"))?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(process, PAGE_SIZE as u64)?;
        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(1, (PAGE_SIZE * 2) as u64)?;
        cpu.set_register(2, 3)?;
        cpu.set_register(3, 1)?;
        kernel.dispatch_svc_for_process(process, SVC_CREATE_SHARED_MEMORY, &mut cpu)?;
        assert_eq!(
            cpu.register(0),
            Some(u64::from(RESULT_INVALID_MEMORY_STATE))
        );
        assert_eq!(kernel.process(process)?.memory_usage_bytes(), 0);
        assert_eq!(kernel.process(process)?.memory_handle_count(), 0);
        Ok(())
    }
}

#[cfg(test)]
mod pool_accounting_tests {
    use super::{
        DEFAULT_APPLET_POOL_BYTES, DEFAULT_PROCESS_MEMORY_LIMIT, DEFAULT_SYSTEM_MOD_HEAP_BYTES,
        DEFAULT_SYSTEM_POOL_BYTES, DEFAULT_SYSTEM_RUNTIME_RESERVE_BYTES, Kernel, KernelError,
        MemoryPoolKind, MemoryPoolLimits, MemoryPoolUsage, ProcessId, ProcessMemoryClass,
        ProcessResourceLimits,
    };
    use std::error::Error;
    use switch1_loader::{AslrSelectedRegions, NpdmInfo, ProcessAddressSpaceLayout};
    use switch1_memory::MemoryRange;

    fn process_id(raw: u64) -> Result<ProcessId, Box<dyn Error>> {
        ProcessId::new(raw)
            .ok_or_else(|| std::io::Error::other("process ID zero is reserved").into())
    }

    fn synthetic_npdm() -> Vec<u8> {
        let mut data = vec![0_u8; 0x140];
        data[0..4].copy_from_slice(b"META");
        data[0x0E] = 0x20;
        data[0x0F] = 0;
        data[0x14..0x18].copy_from_slice(&0x1000_u32.to_le_bytes());
        data[0x1C..0x20].copy_from_slice(&0x1000_u32.to_le_bytes());
        data[0x70..0x74].copy_from_slice(&0x100_u32.to_le_bytes());
        data[0x74..0x78].copy_from_slice(&0x40_u32.to_le_bytes());
        data[0x78..0x7C].copy_from_slice(&0x80_u32.to_le_bytes());
        data[0x7C..0x80].copy_from_slice(&0x40_u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"ACID");
        data[0x100..0x104].copy_from_slice(b"ACI0");
        data[0x110..0x118].copy_from_slice(&0x0100_0000_0000_0001_u64.to_le_bytes());
        data
    }

    fn process_layout(process_id: u64) -> Result<ProcessAddressSpaceLayout, Box<dyn Error>> {
        let npdm = NpdmInfo::parse(&synthetic_npdm())?;
        let regions = AslrSelectedRegions {
            heap_region: Some(MemoryRange {
                base_address: 0x10000,
                size: 0x20000,
            }),
            stack_region: Some(MemoryRange {
                base_address: 0x40000,
                size: 0x10000,
            }),
            static_code: Some(MemoryRange {
                base_address: 0x1000,
                size: 0x1000,
            }),
            main_stack: Some(MemoryRange {
                base_address: 0x4000,
                size: 0x2000,
            }),
            tls: Some(MemoryRange {
                base_address: 0x8000,
                size: 0x1000,
            }),
            ipc: Some(MemoryRange {
                base_address: 0x9000,
                size: 0x1000,
            }),
            gpu: Some(MemoryRange {
                base_address: 0xA000,
                size: 0x1000,
            }),
            ..AslrSelectedRegions::default()
        };
        Ok(ProcessAddressSpaceLayout::build(
            &npdm, process_id, 0x80000, regions,
        )?)
    }

    #[test]
    fn fixed_four_gib_mode_splits_all_capacity_into_three_pools() {
        let limits = MemoryPoolLimits::four_gib_mode();
        assert_eq!(limits.total_bytes(), Some(DEFAULT_PROCESS_MEMORY_LIMIT));
        assert_eq!(limits.applet_bytes, DEFAULT_APPLET_POOL_BYTES);
        assert_eq!(limits.system_bytes, DEFAULT_SYSTEM_POOL_BYTES);
        assert_eq!(
            limits.application_bytes + limits.applet_bytes + limits.system_bytes,
            0x1_0000_0000
        );
        let kernel = Kernel::new(0);
        assert_eq!(
            kernel.memory_pool_usage().system_bytes,
            DEFAULT_SYSTEM_RUNTIME_RESERVE_BYTES
        );
        assert_eq!(
            kernel.system_pool_available_bytes(),
            DEFAULT_SYSTEM_MOD_HEAP_BYTES
        );
    }

    #[test]
    fn per_process_category_limits_and_global_pool_limits_are_independent()
    -> Result<(), Box<dyn Error>> {
        let mut kernel = Kernel::new(0);
        kernel.set_memory_pool_limits(MemoryPoolLimits {
            application_bytes: 0x1000,
            applet_bytes: 0x1000,
            system_bytes: DEFAULT_SYSTEM_RUNTIME_RESERVE_BYTES + 0x1000,
        })?;
        let first = process_id(2)?;
        let second = process_id(3)?;
        kernel.create_process_in_pool(first, 0x2000, MemoryPoolKind::Application)?;
        kernel.create_process_in_pool(second, 0x2000, MemoryPoolKind::Application)?;

        kernel.set_process_resource_limits(
            first,
            ProcessResourceLimits {
                static_code_bytes: 0x1000,
                stack_bytes: 0x1000,
                tls_bytes: 0x1000,
                ipc_bytes: 0x1000,
                gpu_bytes: 0x1000,
            },
        )?;
        kernel.reserve_process_memory(first, ProcessMemoryClass::StaticCode, 0x1000)?;

        assert!(matches!(
            kernel.reserve_process_memory(first, ProcessMemoryClass::StaticCode, 1),
            Err(KernelError::ProcessResourceLimitExceeded { .. })
        ));
        assert!(matches!(
            kernel.reserve_process_memory(second, ProcessMemoryClass::Stack, 1),
            Err(KernelError::MemoryPoolLimitExceeded {
                pool: MemoryPoolKind::Application,
                ..
            })
        ));

        assert_eq!(
            kernel.memory_pool_usage(),
            MemoryPoolUsage {
                application_bytes: 0x1000,
                applet_bytes: 0,
                system_bytes: DEFAULT_SYSTEM_RUNTIME_RESERVE_BYTES,
            }
        );
        kernel.release_process_memory(first, ProcessMemoryClass::StaticCode, 0x1000)?;
        kernel.reserve_process_memory(second, ProcessMemoryClass::Stack, 0x1000)?;
        assert_eq!(
            kernel
                .process(second)?
                .resource_usage(ProcessMemoryClass::Stack),
            0x1000
        );
        assert_eq!(kernel.memory_pool_usage().application_bytes, 0x1000);
        Ok(())
    }

    #[test]
    fn system_resource_heap_uses_system_pool_and_releases_cleanly() -> Result<(), Box<dyn Error>> {
        let mut kernel = Kernel::new(0);
        kernel.set_memory_pool_limits(MemoryPoolLimits {
            application_bytes: DEFAULT_PROCESS_MEMORY_LIMIT
                - DEFAULT_SYSTEM_RUNTIME_RESERVE_BYTES
                - 0x1000,
            applet_bytes: 0,
            system_bytes: DEFAULT_SYSTEM_RUNTIME_RESERVE_BYTES + 0x1000,
        })?;
        let first = process_id(4)?;
        let second = process_id(5)?;
        kernel.create_process(first, 0x4000)?;
        kernel.create_process(second, 0x4000)?;
        kernel.reserve_process_system_resources(first, 0x1000)?;
        assert!(matches!(
            kernel.reserve_process_system_resources(second, 1),
            Err(KernelError::MemoryPoolLimitExceeded {
                pool: MemoryPoolKind::System,
                ..
            })
        ));
        assert_eq!(kernel.process(first)?.system_resource_bytes(), 0x1000);
        kernel.release_process_system_resources(first, 0x1000)?;
        assert_eq!(
            kernel.memory_pool_usage().system_bytes,
            DEFAULT_SYSTEM_RUNTIME_RESERVE_BYTES
        );
        Ok(())
    }

    #[test]
    fn process_layout_charges_static_stack_tls_ipc_gpu_and_system_resources()
    -> Result<(), Box<dyn Error>> {
        let id = process_id(9)?;
        let layout = process_layout(id.raw())?;
        let mut kernel = Kernel::new(0);
        kernel.create_process_with_layout(id, 0x10000, MemoryPoolKind::Application, &layout)?;

        let process = kernel.process(id)?;
        assert_eq!(
            process.resource_usage(ProcessMemoryClass::StaticCode),
            0x1000
        );
        assert_eq!(process.resource_usage(ProcessMemoryClass::Stack), 0x2000);
        assert_eq!(process.resource_usage(ProcessMemoryClass::Tls), 0x1000);
        assert_eq!(process.resource_usage(ProcessMemoryClass::Ipc), 0x1000);
        assert_eq!(process.resource_usage(ProcessMemoryClass::Gpu), 0x1000);
        assert_eq!(process.system_resource_bytes(), 0x1000);
        assert_eq!(process.memory_usage_bytes(), 0x7000);
        assert_eq!(kernel.memory_pool_usage().application_bytes, 0x6000);
        assert_eq!(
            kernel.memory_pool_usage().system_bytes,
            DEFAULT_SYSTEM_RUNTIME_RESERVE_BYTES + 0x1000
        );
        Ok(())
    }

    #[test]
    fn failed_layout_reservation_rolls_back_process_and_every_pool_charge()
    -> Result<(), Box<dyn Error>> {
        let id = process_id(10)?;
        let layout = process_layout(id.raw())?;
        let mut kernel = Kernel::new(0);
        kernel.set_memory_pool_limits(MemoryPoolLimits {
            application_bytes: 0,
            applet_bytes: DEFAULT_PROCESS_MEMORY_LIMIT - DEFAULT_SYSTEM_POOL_BYTES,
            system_bytes: DEFAULT_SYSTEM_POOL_BYTES,
        })?;

        assert!(matches!(
            kernel.create_process_with_layout(id, 0x10000, MemoryPoolKind::Application, &layout),
            Err(KernelError::MemoryPoolLimitExceeded {
                pool: MemoryPoolKind::Application,
                ..
            })
        ));
        assert!(matches!(
            kernel.process(id),
            Err(KernelError::InvalidProcessId { .. })
        ));
        assert_eq!(
            kernel.memory_pool_usage(),
            MemoryPoolUsage {
                application_bytes: 0,
                applet_bytes: 0,
                system_bytes: DEFAULT_SYSTEM_RUNTIME_RESERVE_BYTES,
            }
        );
        Ok(())
    }

    #[test]
    fn pool_limits_cannot_exceed_four_gib_or_shrink_below_live_usage() -> Result<(), Box<dyn Error>>
    {
        let id = process_id(11)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(id, 0x4000)?;
        kernel.reserve_process_memory(id, ProcessMemoryClass::Gpu, 0x1000)?;

        assert!(matches!(
            kernel.set_memory_pool_limits(MemoryPoolLimits {
                application_bytes: DEFAULT_PROCESS_MEMORY_LIMIT,
                applet_bytes: 1,
                system_bytes: 0,
            }),
            Err(KernelError::ProcessMemoryLimitExceeded { .. })
        ));
        assert!(matches!(
            kernel.set_memory_pool_limits(MemoryPoolLimits {
                application_bytes: 0,
                applet_bytes: 0,
                system_bytes: 0,
            }),
            Err(KernelError::MemoryPoolLimitExceeded {
                pool: MemoryPoolKind::Application,
                ..
            })
        ));
        assert_eq!(kernel.memory_pool_usage().application_bytes, 0x1000);
        Ok(())
    }
}

#[cfg(test)]
mod temporary_pool_borrow_tests {
    use super::{
        DEFAULT_PROCESS_MEMORY_LIMIT, DEFAULT_SYSTEM_POOL_BYTES, Kernel, KernelError,
        MAX_APPLICATION_TEMPORARY_BORROW_BYTES, MemoryPoolKind, MemoryPoolLimits, ProcessId,
        ProcessMemoryClass, ProcessResourceLimits,
    };
    use std::error::Error;

    fn process_id(raw: u64) -> Result<ProcessId, Box<dyn Error>> {
        ProcessId::new(raw)
            .ok_or_else(|| std::io::Error::other("process ID zero is reserved").into())
    }

    #[test]
    fn applet_borrow_is_bounded_and_cannot_be_returned_while_in_use() -> Result<(), Box<dyn Error>>
    {
        let mut kernel = Kernel::new(0);
        let limits = MemoryPoolLimits::four_gib_mode();
        kernel.set_memory_pool_limits(limits)?;
        let borrow = kernel
            .borrow_temporary_memory_from_application(MemoryPoolKind::Applet, 8 * 1024 * 1024)?;
        assert_eq!(
            kernel.effective_memory_pool_limit(MemoryPoolKind::Application),
            limits.application_bytes - 8 * 1024 * 1024
        );
        assert_eq!(
            kernel.effective_memory_pool_limit(MemoryPoolKind::Applet),
            limits.applet_bytes + 8 * 1024 * 1024
        );
        assert!(matches!(
            kernel
                .borrow_temporary_memory_from_application(MemoryPoolKind::System, 3 * 1024 * 1024),
            Err(KernelError::TemporaryMemoryBorrowLimitExceeded { .. })
        ));

        let id = process_id(20)?;
        kernel.create_process_in_pool(id, 64 * 1024 * 1024, MemoryPoolKind::Applet)?;
        kernel.set_process_resource_limits(
            id,
            ProcessResourceLimits {
                static_code_bytes: 64 * 1024 * 1024,
                stack_bytes: 64 * 1024 * 1024,
                tls_bytes: 64 * 1024 * 1024,
                ipc_bytes: 64 * 1024 * 1024,
                gpu_bytes: 64 * 1024 * 1024,
            },
        )?;
        kernel.reserve_process_memory(id, ProcessMemoryClass::Gpu, 45 * 1024 * 1024)?;
        assert!(matches!(
            kernel.release_temporary_memory_borrow(&borrow),
            Err(KernelError::TemporaryMemoryBorrowInUse {
                pool: MemoryPoolKind::Applet,
                ..
            })
        ));

        kernel.release_process_memory(id, ProcessMemoryClass::Gpu, 6 * 1024 * 1024)?;
        kernel.release_temporary_memory_borrow(&borrow)?;
        assert_eq!(
            kernel.effective_memory_pool_limit(MemoryPoolKind::Applet),
            limits.applet_bytes
        );
        assert_eq!(
            kernel.effective_memory_pool_limit(MemoryPoolKind::Application),
            limits.application_bytes
        );
        assert_eq!(kernel.memory_pool_usage().applet_bytes, 39 * 1024 * 1024);
        assert_eq!(kernel.memory_pool_usage().application_bytes, 0);
        Ok(())
    }

    #[test]
    fn system_resource_heap_can_temporarily_borrow_and_return_capacity()
    -> Result<(), Box<dyn Error>> {
        let mut kernel = Kernel::new(0);
        let id = process_id(21)?;
        kernel.create_process(id, 64 * 1024 * 1024)?;
        let borrow =
            kernel.borrow_temporary_memory_from_application(MemoryPoolKind::System, 1024 * 1024)?;
        kernel.reserve_process_system_resources(id, 33 * 1024 * 1024)?;
        assert!(matches!(
            kernel.release_temporary_memory_borrow(&borrow),
            Err(KernelError::TemporaryMemoryBorrowInUse {
                pool: MemoryPoolKind::System,
                ..
            })
        ));
        kernel.release_process_system_resources(id, 1024 * 1024)?;
        kernel.release_temporary_memory_borrow(&borrow)?;
        assert_eq!(
            kernel.effective_memory_pool_limit(MemoryPoolKind::System),
            DEFAULT_SYSTEM_POOL_BYTES
        );
        assert_eq!(
            kernel.memory_pool_usage().system_bytes,
            super::DEFAULT_SYSTEM_RUNTIME_RESERVE_BYTES + 32 * 1024 * 1024
        );
        assert_eq!(
            kernel.effective_memory_pool_limit(MemoryPoolKind::Application)
                + DEFAULT_SYSTEM_POOL_BYTES
                + super::DEFAULT_APPLET_POOL_BYTES,
            DEFAULT_PROCESS_MEMORY_LIMIT
        );
        Ok(())
    }

    #[test]
    fn application_cannot_be_a_borrow_target_and_zero_size_borrows_are_rejected() {
        let mut kernel = Kernel::new(0);
        assert!(matches!(
            kernel.borrow_temporary_memory_from_application(MemoryPoolKind::Application, 1),
            Err(KernelError::InvalidTemporaryMemoryBorrowTarget { .. })
        ));
        assert!(matches!(
            kernel.borrow_temporary_memory_from_application(MemoryPoolKind::Applet, 0),
            Err(KernelError::InvalidTemporaryMemoryBorrowTarget { .. })
        ));
        assert!(matches!(
            kernel.borrow_temporary_memory_from_application(
                MemoryPoolKind::System,
                MAX_APPLICATION_TEMPORARY_BORROW_BYTES + 1
            ),
            Err(KernelError::TemporaryMemoryBorrowLimitExceeded { .. })
        ));
    }
}

#[cfg(test)]
mod resource_limit_lifecycle_tests {
    use super::{
        Aarch64Cpu, EventResetMode, Kernel, KernelError, LimitableResource, MemoryPoolKind,
        ProcessId, ProcessMemoryClass, RESULT_INVALID_HANDLE, RESULT_INVALID_MEMORY_STATE,
        RESULT_SUCCESS, ResourceLimitHandle, SVC_CLOSE_HANDLE, SVC_CREATE_RESOURCE_LIMIT,
        SVC_CREATE_TRANSFER_MEMORY, SVC_GET_RESOURCE_LIMIT_CURRENT_VALUE,
        SVC_GET_RESOURCE_LIMIT_LIMIT_VALUE, SVC_GET_RESOURCE_LIMIT_PEAK_VALUE,
        SVC_SET_RESOURCE_LIMIT_LIMIT_VALUE, SvcAction, ThreadCreateInfo, ThreadState,
    };
    use std::error::Error;
    use switch1_memory::{GuestMemory, MEMORY_STATE_HEAP, MemoryPermissions, PAGE_SIZE};

    fn process_id(raw: u64) -> Result<ProcessId, Box<dyn Error>> {
        ProcessId::new(raw)
            .ok_or_else(|| std::io::Error::other("process ID zero is reserved").into())
    }

    fn read_resource_value(
        kernel: &mut Kernel,
        cpu: &mut Aarch64Cpu,
        svc: u16,
        handle: ResourceLimitHandle,
        resource: LimitableResource,
    ) -> Result<i64, Box<dyn Error>> {
        cpu.set_register(1, u64::from(handle.raw()))?;
        cpu.set_register(2, resource as u64)?;
        kernel.dispatch_svc(svc, cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        Ok(cpu.register(1).unwrap_or_default() as i64)
    }

    fn set_resource_value(
        kernel: &mut Kernel,
        cpu: &mut Aarch64Cpu,
        handle: ResourceLimitHandle,
        resource: LimitableResource,
        value: i64,
    ) -> Result<(), Box<dyn Error>> {
        cpu.set_register(0, u64::from(handle.raw()))?;
        cpu.set_register(1, resource as u64)?;
        cpu.set_register(2, value as u64)?;
        kernel.dispatch_svc(SVC_SET_RESOURCE_LIMIT_LIMIT_VALUE, cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        Ok(())
    }

    fn create_resource_limit(
        kernel: &mut Kernel,
        cpu: &mut Aarch64Cpu,
    ) -> Result<ResourceLimitHandle, Box<dyn Error>> {
        kernel.dispatch_svc(SVC_CREATE_RESOURCE_LIMIT, cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        Ok(ResourceLimitHandle(
            cpu.register(1).unwrap_or_default() as u32
        ))
    }

    #[test]
    fn resource_limit_svc_enforces_and_tracks_memory_thread_and_event_lifetimes()
    -> Result<(), Box<dyn Error>> {
        let owner = process_id(1)?;
        let process = process_id(2)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process_in_pool(process, 0x4000, MemoryPoolKind::Application)?;
        let mut cpu = Aarch64Cpu::new(0);
        let handle = create_resource_limit(&mut kernel, &mut cpu)?;

        set_resource_value(
            &mut kernel,
            &mut cpu,
            handle,
            LimitableResource::PhysicalMemoryMax,
            0x1000,
        )?;
        set_resource_value(
            &mut kernel,
            &mut cpu,
            handle,
            LimitableResource::ThreadCountMax,
            1,
        )?;
        set_resource_value(
            &mut kernel,
            &mut cpu,
            handle,
            LimitableResource::EventCountMax,
            1,
        )?;
        kernel.attach_process_resource_limit(process, handle)?;
        assert!(matches!(
            kernel.attach_process_resource_limit(process, handle),
            Err(KernelError::ProcessResourceLimitAlreadyAttached { .. })
        ));

        kernel.set_current_process(process)?;
        let thread = kernel.create_thread(ThreadCreateInfo {
            entry_pc: 0x100,
            argument: 0,
            stack_top: 0x8000,
            priority: 20,
            processor_id: -2,
        })?;
        assert!(matches!(
            kernel.create_thread(ThreadCreateInfo {
                entry_pc: 0x200,
                argument: 0,
                stack_top: 0x9000,
                priority: 20,
                processor_id: -2,
            }),
            Err(KernelError::ResourceLimitExceeded {
                resource: LimitableResource::ThreadCountMax,
                ..
            })
        ));
        kernel.start_thread(thread)?;
        assert_eq!(kernel.schedule_next()?, Some(thread));
        assert_eq!(kernel.exit_current_thread(), Ok(()));
        assert_eq!(kernel.thread(thread)?.state(), ThreadState::Terminated);

        let event = kernel.create_event(EventResetMode::Manual)?;
        assert!(matches!(
            kernel.create_event(EventResetMode::Auto),
            Err(KernelError::ResourceLimitExceeded {
                resource: LimitableResource::EventCountMax,
                ..
            })
        ));
        cpu.set_register(0, u64::from(event.raw()))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));

        kernel.reserve_process_memory(process, ProcessMemoryClass::Gpu, 0x1000)?;
        assert!(matches!(
            kernel.reserve_process_memory(process, ProcessMemoryClass::Gpu, 1),
            Err(KernelError::ResourceLimitExceeded {
                resource: LimitableResource::PhysicalMemoryMax,
                requested: 0x1001,
                limit: 0x1000,
            })
        ));
        kernel.release_process_memory(process, ProcessMemoryClass::Gpu, 0x1000)?;

        kernel.set_current_process(owner)?;
        assert_eq!(
            read_resource_value(
                &mut kernel,
                &mut cpu,
                SVC_GET_RESOURCE_LIMIT_CURRENT_VALUE,
                handle,
                LimitableResource::ThreadCountMax,
            )?,
            0
        );
        assert_eq!(
            read_resource_value(
                &mut kernel,
                &mut cpu,
                SVC_GET_RESOURCE_LIMIT_PEAK_VALUE,
                handle,
                LimitableResource::ThreadCountMax,
            )?,
            1
        );
        assert_eq!(
            read_resource_value(
                &mut kernel,
                &mut cpu,
                SVC_GET_RESOURCE_LIMIT_CURRENT_VALUE,
                handle,
                LimitableResource::EventCountMax,
            )?,
            0
        );
        assert_eq!(
            read_resource_value(
                &mut kernel,
                &mut cpu,
                SVC_GET_RESOURCE_LIMIT_PEAK_VALUE,
                handle,
                LimitableResource::EventCountMax,
            )?,
            1
        );
        assert_eq!(
            read_resource_value(
                &mut kernel,
                &mut cpu,
                SVC_GET_RESOURCE_LIMIT_CURRENT_VALUE,
                handle,
                LimitableResource::PhysicalMemoryMax,
            )?,
            0
        );
        assert_eq!(
            read_resource_value(
                &mut kernel,
                &mut cpu,
                SVC_GET_RESOURCE_LIMIT_PEAK_VALUE,
                handle,
                LimitableResource::PhysicalMemoryMax,
            )?,
            0x1000
        );
        assert_eq!(
            read_resource_value(
                &mut kernel,
                &mut cpu,
                SVC_GET_RESOURCE_LIMIT_LIMIT_VALUE,
                handle,
                LimitableResource::PhysicalMemoryMax,
            )?,
            0x1000
        );

        cpu.set_register(0, u64::from(handle.raw()))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        cpu.set_register(1, u64::from(handle.raw()))?;
        cpu.set_register(2, LimitableResource::ThreadCountMax as u64)?;
        kernel.dispatch_svc(SVC_GET_RESOURCE_LIMIT_CURRENT_VALUE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_INVALID_HANDLE)));

        kernel.destroy_process(process)?;
        assert!(kernel.resource_limits.is_empty());
        Ok(())
    }

    #[test]
    fn transfer_memory_resource_count_tracks_create_failure_and_final_close()
    -> Result<(), Box<dyn Error>> {
        let owner = process_id(1)?;
        let mut kernel = Kernel::new(0);
        let mut cpu = Aarch64Cpu::new(0);
        let handle = create_resource_limit(&mut kernel, &mut cpu)?;
        set_resource_value(
            &mut kernel,
            &mut cpu,
            handle,
            LimitableResource::TransferMemoryCountMax,
            1,
        )?;
        kernel.attach_process_resource_limit(owner, handle)?;

        let mut memory = GuestMemory::try_new(0x10_000)?;
        memory.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        memory.write_u32(0x2000, 0xCAFE_BABE)?;
        memory.reserve_memory_state(0x4000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        memory.write_u32(0x4000, 0xABCD_EF01)?;
        assert_eq!(memory.query_region(0x2000)?.memory_state, MEMORY_STATE_HEAP);
        assert_eq!(memory.read_u32(0x2000)?, 0xCAFE_BABE);
        assert_eq!(kernel.process(owner)?.resource_limit, Some(handle));
        assert_eq!(
            kernel.get_resource_limit_limit_value(
                handle,
                LimitableResource::TransferMemoryCountMax,
            )?,
            1
        );
        assert_eq!(
            kernel.get_resource_limit_current_value(
                handle,
                LimitableResource::TransferMemoryCountMax,
            )?,
            0
        );

        cpu.set_register(1, 0x2000)?;
        cpu.set_register(2, PAGE_SIZE as u64)?;
        cpu.set_register(3, u64::from(MemoryPermissions::READ.bits()))?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(SVC_CREATE_TRANSFER_MEMORY, &mut cpu, &mut memory,)?,
            SvcAction::Returned
        );
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        let transfer_handle = cpu.register(1).unwrap_or_default() as u32;

        assert_eq!(
            read_resource_value(
                &mut kernel,
                &mut cpu,
                SVC_GET_RESOURCE_LIMIT_CURRENT_VALUE,
                handle,
                LimitableResource::TransferMemoryCountMax,
            )?,
            1
        );
        assert_eq!(
            read_resource_value(
                &mut kernel,
                &mut cpu,
                SVC_GET_RESOURCE_LIMIT_PEAK_VALUE,
                handle,
                LimitableResource::TransferMemoryCountMax,
            )?,
            1
        );

        cpu.set_register(1, 0x4000)?;
        cpu.set_register(2, PAGE_SIZE as u64)?;
        cpu.set_register(3, u64::from(MemoryPermissions::READ.bits()))?;
        kernel.dispatch_svc_with_memory(SVC_CREATE_TRANSFER_MEMORY, &mut cpu, &mut memory)?;
        assert_eq!(
            cpu.register(0),
            Some(u64::from(RESULT_INVALID_MEMORY_STATE))
        );
        assert_eq!(memory.query_region(0x4000)?.memory_state, MEMORY_STATE_HEAP);

        cpu.set_register(0, u64::from(transfer_handle))?;
        kernel.dispatch_svc_with_memory(SVC_CLOSE_HANDLE, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        assert_eq!(
            read_resource_value(
                &mut kernel,
                &mut cpu,
                SVC_GET_RESOURCE_LIMIT_CURRENT_VALUE,
                handle,
                LimitableResource::TransferMemoryCountMax,
            )?,
            0
        );
        assert_eq!(
            read_resource_value(
                &mut kernel,
                &mut cpu,
                SVC_GET_RESOURCE_LIMIT_PEAK_VALUE,
                handle,
                LimitableResource::TransferMemoryCountMax,
            )?,
            1
        );

        cpu.set_register(0, u64::from(handle.raw()))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        Ok(())
    }

    #[test]
    fn process_destruction_releases_resource_limit_attachment_but_not_open_owner_handle()
    -> Result<(), Box<dyn Error>> {
        let owner = process_id(1)?;
        let child = process_id(3)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(child, 0x4000)?;
        let mut cpu = Aarch64Cpu::new(0);
        let handle = create_resource_limit(&mut kernel, &mut cpu)?;
        kernel.attach_process_resource_limit(child, handle)?;

        // The owner cannot disappear while it still owns an open ResourceLimit handle.
        kernel.set_current_process(child)?;
        assert!(matches!(
            kernel.destroy_process(owner),
            Err(KernelError::ProcessBusy { .. })
        ));

        // A child may detach while the owner's open handle remains available.
        kernel.set_current_process(owner)?;
        kernel.destroy_process(child)?;
        assert_eq!(kernel.resource_limits.len(), 1);
        assert_eq!(kernel.resource_limits[0].attached_processes, 0);
        assert!(kernel.resource_limits[0].handle_open);

        cpu.set_register(0, u64::from(handle.raw()))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        assert!(kernel.resource_limits.is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod session_resource_limit_tests {
    use super::{
        Aarch64Cpu, Kernel, LimitableResource, ProcessId, RESULT_INVALID_STATE, RESULT_SUCCESS,
        ResourceLimitHandle, SVC_CLOSE_HANDLE, SVC_CREATE_RESOURCE_LIMIT, SVC_CREATE_SESSION,
        SVC_GET_RESOURCE_LIMIT_CURRENT_VALUE, SVC_GET_RESOURCE_LIMIT_PEAK_VALUE,
        SVC_SET_RESOURCE_LIMIT_LIMIT_VALUE,
    };
    use std::error::Error;
    use switch1_memory::{GuestMemory, MEMORY_STATE_HEAP, PAGE_SIZE};

    fn process_id(raw: u64) -> Result<ProcessId, Box<dyn Error>> {
        ProcessId::new(raw)
            .ok_or_else(|| std::io::Error::other("process ID zero is reserved").into())
    }

    fn set_limit(
        kernel: &mut Kernel,
        cpu: &mut Aarch64Cpu,
        handle: ResourceLimitHandle,
        limit: i64,
    ) -> Result<(), Box<dyn Error>> {
        cpu.set_register(0, u64::from(handle.raw()))?;
        cpu.set_register(1, LimitableResource::SessionCountMax as u64)?;
        cpu.set_register(2, limit as u64)?;
        kernel.dispatch_svc(SVC_SET_RESOURCE_LIMIT_LIMIT_VALUE, cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        Ok(())
    }

    fn query_session_count(
        kernel: &mut Kernel,
        cpu: &mut Aarch64Cpu,
        svc: u16,
        handle: ResourceLimitHandle,
    ) -> Result<i64, Box<dyn Error>> {
        cpu.set_register(1, u64::from(handle.raw()))?;
        cpu.set_register(2, LimitableResource::SessionCountMax as u64)?;
        kernel.dispatch_svc(svc, cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        Ok(cpu.register(1).unwrap_or_default() as i64)
    }

    #[test]
    fn create_session_svc_enforces_limit_and_releases_after_both_handles_close()
    -> Result<(), Box<dyn Error>> {
        let owner = process_id(1)?;
        let client_process = process_id(4)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(client_process, 0x4000)?;
        let mut cpu = Aarch64Cpu::new(0);

        kernel.dispatch_svc(SVC_CREATE_RESOURCE_LIMIT, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        let resource_limit = ResourceLimitHandle(cpu.register(1).unwrap_or_default() as u32);
        set_limit(&mut kernel, &mut cpu, resource_limit, 1)?;
        kernel.attach_process_resource_limit(client_process, resource_limit)?;
        kernel.set_current_process(client_process)?;
        let mut memory = GuestMemory::try_new(0x4000)?;
        memory.reserve_memory_state(0x1000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        cpu.set_register(0, 0x1000)?;
        cpu.set_register(1, 0x1004)?;
        cpu.set_register(2, 0)?;
        cpu.set_register(3, 0x1234_5678)?;
        kernel.dispatch_svc_with_memory(SVC_CREATE_SESSION, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        let server = memory.read_u32(0x1000)?;
        let client = memory.read_u32(0x1004)?;
        assert_ne!(server, 0);
        assert_ne!(client, 0);
        assert_ne!(server, client);
        assert_eq!(kernel.session_info(server), Some((false, 0x1234_5678)));
        assert_eq!(kernel.session_info(client), Some((false, 0x1234_5678)));

        // A second session exceeds the process's one-session limit.
        cpu.set_register(0, 0x1000)?;
        cpu.set_register(1, 0x1004)?;
        cpu.set_register(2, 0)?;
        cpu.set_register(3, 0x8765_4321)?;
        kernel.dispatch_svc_with_memory(SVC_CREATE_SESSION, &mut cpu, &mut memory)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_INVALID_STATE)));

        // Closing only one side leaves the session object and its charge alive.
        cpu.set_register(0, u64::from(server))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        assert_eq!(kernel.session_info(server), None);
        assert_eq!(kernel.session_info(client), Some((false, 0x1234_5678)));

        kernel.set_current_process(owner)?;
        assert_eq!(
            query_session_count(
                &mut kernel,
                &mut cpu,
                SVC_GET_RESOURCE_LIMIT_CURRENT_VALUE,
                resource_limit,
            )?,
            1
        );
        assert_eq!(
            query_session_count(
                &mut kernel,
                &mut cpu,
                SVC_GET_RESOURCE_LIMIT_PEAK_VALUE,
                resource_limit,
            )?,
            1
        );

        kernel.set_current_process(client_process)?;
        cpu.set_register(0, u64::from(client))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        assert_eq!(kernel.session_info(client), None);

        kernel.set_current_process(owner)?;
        assert_eq!(
            query_session_count(
                &mut kernel,
                &mut cpu,
                SVC_GET_RESOURCE_LIMIT_CURRENT_VALUE,
                resource_limit,
            )?,
            0
        );
        cpu.set_register(0, u64::from(resource_limit.raw()))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        kernel.destroy_process(client_process)?;
        assert!(kernel.sessions.is_empty());
        assert!(kernel.resource_limits.is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod hipc_transport_tests {
    use super::{
        Aarch64Cpu, EventHandle, EventResetMode, Kernel, KernelError, MemoryHandle, ProcessId,
        RESULT_INTERRUPTED, RESULT_INVALID_HANDLE, RESULT_SUCCESS, RESULT_TIMEOUT,
        SVC_ACCEPT_SESSION, SVC_CLOSE_HANDLE, SVC_CONNECT_TO_NAMED_PORT, SVC_CREATE_PORT,
        SVC_REPLY_AND_RECEIVE, SVC_SEND_ASYNC_REQUEST_WITH_USER_BUFFER, SVC_SEND_SYNC_REQUEST,
        SVC_SEND_SYNC_REQUEST_WITH_USER_BUFFER, SVC_WAIT_SYNCHRONIZATION, ThreadCreateInfo,
    };
    use std::error::Error;
    use switch1_memory::{GuestMemory, MEMORY_STATE_HEAP, MemoryPermissions, PAGE_SIZE};

    fn process_id(raw: u64) -> Result<ProcessId, Box<dyn Error>> {
        ProcessId::new(raw)
            .ok_or_else(|| std::io::Error::other("process ID zero is reserved").into())
    }

    fn cmif_message(signature: &[u8; 4], method_id: u32) -> Vec<u8> {
        let mut message = vec![0_u8; 0x100];
        message[0..4].copy_from_slice(&1_u32.to_le_bytes());
        message[4..8].copy_from_slice(&4_u32.to_le_bytes());
        message[16..20].copy_from_slice(signature);
        message[20..22].copy_from_slice(&1_u16.to_le_bytes());
        message[24..28].copy_from_slice(&method_id.to_le_bytes());
        message[28..32].copy_from_slice(&0xAABB_CCDD_u32.to_le_bytes());
        message
    }

    fn cmif_message_with_pointer(
        signature: &[u8; 4],
        method_id: u32,
        pointer_address: u64,
        pointer_size: u16,
        receive_list_count: u8,
    ) -> Vec<u8> {
        let mut message = vec![0_u8; 0x100];
        message[0..4].copy_from_slice(&(1_u32 | (1_u32 << 16)).to_le_bytes());
        let header1 = 4_u32 | (u32::from(receive_list_count) << 10);
        message[4..8].copy_from_slice(&header1.to_le_bytes());
        let tag = (u32::from(pointer_size) << 16)
            | ((pointer_address >> 32) as u32 & 0xF) << 12
            | (((pointer_address >> 36) as u32 & 0x7) << 6);
        message[8..12].copy_from_slice(&tag.to_le_bytes());
        message[12..16].copy_from_slice(&(pointer_address as u32).to_le_bytes());
        message[16..20].copy_from_slice(signature);
        message[20..22].copy_from_slice(&1_u16.to_le_bytes());
        message[24..28].copy_from_slice(&method_id.to_le_bytes());
        message[28..32].copy_from_slice(&0xAABB_CCDD_u32.to_le_bytes());
        message
    }

    fn cmif_message_with_handles(
        signature: &[u8; 4],
        method_id: u32,
        copy_handle: u32,
        move_handle: u32,
    ) -> Vec<u8> {
        let mut message = vec![0_u8; 0x100];
        message[0..4].copy_from_slice(&1_u32.to_le_bytes());
        message[4..8].copy_from_slice(&(0x8000_0000_u32 | 4).to_le_bytes());
        message[8..12].copy_from_slice(&((1_u32 << 1) | (1_u32 << 5)).to_le_bytes());
        message[12..16].copy_from_slice(&copy_handle.to_le_bytes());
        message[16..20].copy_from_slice(&move_handle.to_le_bytes());
        message[32..36].copy_from_slice(signature);
        message[36..38].copy_from_slice(&1_u16.to_le_bytes());
        message[40..44].copy_from_slice(&method_id.to_le_bytes());
        message[44..48].copy_from_slice(&0xAABB_CCDD_u32.to_le_bytes());
        message
    }

    fn cmif_message_with_map_buffers(
        signature: &[u8; 4],
        method_id: u32,
        send: &[(u64, u64, u8)],
        receive: &[(u64, u64, u8)],
        exchange: &[(u64, u64, u8)],
    ) -> Vec<u8> {
        let mut message = vec![0_u8; 0x100];
        let header0 = 1_u32
            | ((send.len() as u32) << 20)
            | ((receive.len() as u32) << 24)
            | ((exchange.len() as u32) << 28);
        message[0..4].copy_from_slice(&header0.to_le_bytes());
        message[4..8].copy_from_slice(&4_u32.to_le_bytes());

        let mut cursor = 8_usize;
        for descriptors in [send, receive, exchange] {
            for (address, size, attributes) in descriptors {
                let tag = (u32::from(*attributes) & 0x3)
                    | ((((*size >> 32) as u32) & 0xF) << 24)
                    | ((((*address >> 32) as u32) & 0xF) << 28)
                    | ((((*address >> 36) as u32) & 0x7) << 2);
                message[cursor..cursor + 4].copy_from_slice(&(*size as u32).to_le_bytes());
                message[cursor + 4..cursor + 8].copy_from_slice(&(*address as u32).to_le_bytes());
                message[cursor + 8..cursor + 12].copy_from_slice(&tag.to_le_bytes());
                cursor += 12;
            }
        }
        let raw_offset = cursor.div_ceil(16) * 16;
        message[raw_offset..raw_offset + 4].copy_from_slice(signature);
        message[raw_offset + 4..raw_offset + 6].copy_from_slice(&1_u16.to_le_bytes());
        message[raw_offset + 8..raw_offset + 12].copy_from_slice(&method_id.to_le_bytes());
        message[raw_offset + 12..raw_offset + 16].copy_from_slice(&0xAABB_CCDD_u32.to_le_bytes());
        message
    }

    fn cmif_domain_invoke(method_id: u32, target_object: u32, input_object: u32) -> Vec<u8> {
        let mut message = vec![0_u8; 0x100];
        message[0..4].copy_from_slice(&1_u32.to_le_bytes());
        message[4..8].copy_from_slice(&9_u32.to_le_bytes());
        message[16] = 1;
        message[17] = 1;
        message[18..20].copy_from_slice(&16_u16.to_le_bytes());
        message[20..24].copy_from_slice(&target_object.to_le_bytes());
        message[32..36].copy_from_slice(b"SFCI");
        message[36..38].copy_from_slice(&1_u16.to_le_bytes());
        message[40..44].copy_from_slice(&method_id.to_le_bytes());
        message[48..52].copy_from_slice(&input_object.to_le_bytes());
        message
    }

    fn cmif_domain_release(object_id: u32) -> Vec<u8> {
        let mut message = vec![0_u8; 0x100];
        message[0..4].copy_from_slice(&1_u32.to_le_bytes());
        message[4..8].copy_from_slice(&4_u32.to_le_bytes());
        message[16] = 2;
        message[20..24].copy_from_slice(&object_id.to_le_bytes());
        message
    }

    fn cmif_domain_response(object_id: u32) -> Vec<u8> {
        let mut message = vec![0_u8; 0x100];
        message[0..4].copy_from_slice(&1_u32.to_le_bytes());
        message[4..8].copy_from_slice(&9_u32.to_le_bytes());
        message[16..20].copy_from_slice(&1_u32.to_le_bytes());
        message[32..36].copy_from_slice(b"SFCO");
        message[36..38].copy_from_slice(&1_u16.to_le_bytes());
        message[48..52].copy_from_slice(&object_id.to_le_bytes());
        message
    }

    fn thread_info(entry_pc: u64, priority: i32) -> ThreadCreateInfo {
        ThreadCreateInfo {
            entry_pc,
            argument: 0,
            stack_top: 0x8000,
            priority,
            processor_id: -2,
        }
    }

    #[test]
    fn named_port_access_list_restricts_clients_and_can_be_cleared() -> Result<(), Box<dyn Error>> {
        let server_process = process_id(1)?;
        let allowed_process = process_id(2)?;
        let denied_process = process_id(3)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(allowed_process, 0x10000)?;
        kernel.create_process(denied_process, 0x10000)?;

        let port = kernel.manage_named_port("test:access-policy", 3)?;
        kernel.set_named_port_access_list(port, Some(&[allowed_process, allowed_process]))?;

        kernel.set_current_process(denied_process)?;
        assert!(matches!(
            kernel.connect_to_named_port("test:access-policy"),
            Err(KernelError::NamedPortAccessDenied { process_id, .. })
                if process_id == denied_process.raw()
        ));

        kernel.set_current_process(allowed_process)?;
        let client_session = kernel.connect_to_named_port("test:access-policy")?;
        assert_ne!(client_session, 0);
        kernel.set_current_process(server_process)?;
        let server_session = kernel.accept_session(port)?;
        assert_ne!(server_session, 0);

        kernel.set_named_port_access_list(port, Some(&[]))?;
        kernel.set_current_process(allowed_process)?;
        assert!(matches!(
            kernel.connect_to_named_port("test:access-policy"),
            Err(KernelError::NamedPortAccessDenied { .. })
        ));

        kernel.set_current_process(server_process)?;
        kernel.set_named_port_access_list(port, None)?;
        kernel.set_current_process(denied_process)?;
        let public_session = kernel.connect_to_named_port("test:access-policy")?;
        assert_ne!(public_session, 0);
        Ok(())
    }

    #[test]
    fn named_port_svc_uses_pointer_outputs_and_accepts_remote_client() -> Result<(), Box<dyn Error>>
    {
        let server_process = process_id(1)?;
        let client_process = process_id(2)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(client_process, 0x10000)?;

        let mut server_memory = GuestMemory::try_new(0x10000)?;
        server_memory.reserve_memory_state(0x1000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        server_memory.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        server_memory.write(0x2000, b"test:ipc\0")?;

        let mut cpu = Aarch64Cpu::new(0);
        cpu.set_register(0, 0x1000)?;
        cpu.set_register(1, 0x1004)?;
        cpu.set_register(2, 2)?;
        cpu.set_register(3, 0)?;
        cpu.set_register(4, 0x2000)?;
        kernel.dispatch_svc_with_memory(SVC_CREATE_PORT, &mut cpu, &mut server_memory)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        let server_port = server_memory.read_u32(0x1000)?;
        let client_port = server_memory.read_u32(0x1004)?;
        assert_ne!(server_port, 0);
        assert_ne!(client_port, 0);

        let mut client_memory = GuestMemory::try_new(0x10000)?;
        client_memory.reserve_memory_state(0x1000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        client_memory.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        client_memory.write(0x2000, b"test:ipc\0")?;
        kernel.set_current_process(client_process)?;
        cpu.set_register(0, 0x1000)?;
        cpu.set_register(1, 0x2000)?;
        kernel.dispatch_svc_with_memory(SVC_CONNECT_TO_NAMED_PORT, &mut cpu, &mut client_memory)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        let client_session = client_memory.read_u32(0x1000)?;
        assert_ne!(client_session, 0);

        kernel.set_current_process(server_process)?;
        cpu.set_register(0, 0x1000)?;
        cpu.set_register(1, u64::from(server_port))?;
        kernel.dispatch_svc_with_memory(SVC_ACCEPT_SESSION, &mut cpu, &mut server_memory)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        let server_session = server_memory.read_u32(0x1000)?;
        assert_ne!(server_session, 0);
        assert_ne!(server_session, client_session);

        kernel.set_current_process(client_process)?;
        cpu.set_register(0, u64::from(client_session))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        kernel.set_current_process(server_process)?;
        cpu.set_register(0, u64::from(server_session))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));

        cpu.set_register(0, u64::from(server_port))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        cpu.set_register(0, u64::from(client_port))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut cpu)?;
        assert_eq!(cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        kernel.destroy_process(client_process)?;
        Ok(())
    }

    #[test]
    fn closing_client_session_cancels_queued_ipc_and_releases_server_quota()
    -> Result<(), Box<dyn Error>> {
        let server_process = process_id(1)?;
        let client_process = process_id(2)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(client_process, 0x10000)?;
        let server_port = kernel.manage_named_port("test:close-queued", 2)?;
        kernel.set_current_process(client_process)?;
        let client_session = kernel.connect_to_named_port("test:close-queued")?;
        kernel.set_current_process(server_process)?;
        let server_session = kernel.accept_session(server_port)?;

        let mut client_memory = GuestMemory::try_new(0x20000)?;
        client_memory.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        client_memory.reserve_memory_state(0x5000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        client_memory.write(0x5000, b"queued!!")?;
        let mut client_cpu = Aarch64Cpu::new(0);
        kernel.set_current_process(client_process)?;
        let client_thread = kernel.create_thread(thread_info(0x100, 10))?;
        kernel.set_thread_local_region(client_thread, 0x2000)?;
        kernel.start_thread(client_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(client_thread));

        let request = cmif_message_with_map_buffers(b"SFCI", 0x61, &[(0x5000, 8, 0)], &[], &[]);
        client_memory.write(0x2000, &request)?;
        client_cpu.set_register(0, u64::from(client_session))?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_SEND_SYNC_REQUEST,
                &mut client_cpu,
                &mut client_memory,
            )?,
            super::SvcAction::Reschedule
        );
        assert_eq!(kernel.process(server_process)?.ipc_bytes, PAGE_SIZE as u64);

        client_cpu.set_register(0, u64::from(client_session))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut client_cpu)?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        assert_eq!(kernel.process(server_process)?.ipc_bytes, 0);
        assert_eq!(kernel.current_thread, None);
        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        kernel.complete_pending_ipc(&mut client_cpu, &mut client_memory)?;
        assert_eq!(
            client_cpu.register(0),
            Some(u64::from(super::RESULT_INVALID_STATE))
        );
        let mut failure = vec![0_u8; 0x100];
        client_memory.read(0x2000, &mut failure)?;
        let parsed = super::ipc::HipcMessage::parse(&failure)?;
        assert!(parsed.raw_data.starts_with(b"SFCO"));
        assert_eq!(
            u32::from_le_bytes(parsed.raw_data[8..12].try_into()?),
            super::RESULT_INVALID_STATE
        );

        kernel.set_current_process(server_process)?;
        client_cpu.set_register(0, u64::from(server_session))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut client_cpu)?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        assert!(kernel.sessions.is_empty());
        Ok(())
    }

    #[test]
    fn synchronous_cmif_request_reaches_server_and_sfco_reply_resumes_client()
    -> Result<(), Box<dyn Error>> {
        let server_process = process_id(1)?;
        let client_process = process_id(2)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(client_process, 0x10000)?;

        let server_port = kernel.manage_named_port("test:roundtrip", 2)?;
        kernel.set_current_process(client_process)?;
        let client_session = kernel.connect_to_named_port("test:roundtrip")?;
        kernel.set_current_process(server_process)?;
        let server_session = kernel.accept_session(server_port)?;

        let mut server_memory = GuestMemory::try_new(0x10000)?;
        server_memory.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        server_memory.reserve_memory_state(0x3000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        server_memory.reserve_memory_state(0x4000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        server_memory.write_u32(0x4000, server_session)?;
        let mut client_memory = GuestMemory::try_new(0x10000)?;
        client_memory.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;

        let mut server_cpu = Aarch64Cpu::new(0);
        let mut client_cpu = Aarch64Cpu::new(0);
        kernel.set_current_process(server_process)?;
        let server_thread = kernel.create_thread(thread_info(0x100, 20))?;
        kernel.set_thread_local_region(server_thread, 0x2000)?;
        kernel.start_thread(server_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(server_thread));

        // Server blocks in ReplyAndReceive with no queued command yet.
        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, 0)?;
        server_cpu.set_register(4, u64::MAX)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Reschedule
        );
        assert_eq!(kernel.current_thread, None);

        // The client becomes runnable after the server blocks.
        kernel.set_current_process(client_process)?;
        let client_thread = kernel.create_thread(thread_info(0x100, 10))?;
        kernel.set_thread_local_region(client_thread, 0x2000)?;
        kernel.start_thread(client_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(client_thread));

        let copy_handle = kernel.create_shared_memory(
            PAGE_SIZE,
            MemoryPermissions::ALL,
            MemoryPermissions::READ,
        )?;
        let move_handle = kernel.create_shared_memory(
            PAGE_SIZE,
            MemoryPermissions::ALL,
            MemoryPermissions::READ,
        )?;
        let request =
            cmif_message_with_handles(b"SFCI", 0x2A, copy_handle.raw(), move_handle.raw());
        client_memory.write(0x2000, &request)?;
        client_cpu.set_register(0, u64::from(client_session))?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_SEND_SYNC_REQUEST,
                &mut client_cpu,
                &mut client_memory,
            )?,
            super::SvcAction::Reschedule
        );
        assert_eq!(kernel.current_thread, Some(server_thread));

        // The blocked server resumes with the full HIPC request in its TLS buffer.
        kernel.complete_pending_ipc(&mut server_cpu, &mut server_memory)?;
        assert_eq!(server_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        assert_eq!(server_memory.read_u32(0x3000)?, 0);
        let mut received = vec![0_u8; 0x100];
        server_memory.read(0x2000, &mut received)?;
        assert_eq!(&received[32..36], b"SFCI");
        assert_eq!(u32::from_le_bytes(received[40..44].try_into()?), 0x2A);
        let receiver_copy = MemoryHandle(u32::from_le_bytes(received[12..16].try_into()?));
        let receiver_move = MemoryHandle(u32::from_le_bytes(received[16..20].try_into()?));
        assert_ne!(receiver_copy, copy_handle);
        assert_ne!(receiver_move, move_handle);
        assert_eq!(kernel.current_process_id(), server_process);
        assert!(kernel.shared_memory(receiver_copy).is_some());
        assert!(kernel.shared_memory(receiver_move).is_some());
        kernel.set_current_process(client_process)?;
        assert!(kernel.shared_memory(copy_handle).is_some());
        assert!(kernel.shared_memory(move_handle).is_none());
        kernel.set_current_process(server_process)?;

        // A minimal SFCO response is written by the server service handler.
        let response = cmif_message(b"SFCO", 0);
        server_memory.write(0x2000, &response)?;
        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, u64::from(server_session))?;
        server_cpu.set_register(4, 0)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Returned
        );
        assert_eq!(server_cpu.register(0), Some(u64::from(RESULT_TIMEOUT)));

        // The client is woken and receives the SFCO message in its own TLS buffer.
        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        kernel.complete_pending_ipc(&mut client_cpu, &mut client_memory)?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        let mut returned = vec![0_u8; 0x100];
        client_memory.read(0x2000, &mut returned)?;
        assert_eq!(&returned[16..20], b"SFCO");
        assert_eq!(u32::from_le_bytes(returned[24..28].try_into()?), 0);

        kernel.set_current_process(server_process)?;
        server_cpu.set_register(0, u64::from(receiver_copy.raw()))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut server_cpu)?;
        assert_eq!(server_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        server_cpu.set_register(0, u64::from(receiver_move.raw()))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut server_cpu)?;
        assert_eq!(server_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        kernel.set_current_process(client_process)?;
        client_cpu.set_register(0, u64::from(copy_handle.raw()))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut client_cpu)?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));

        Ok(())
    }

    #[test]
    fn synchronous_ipc_transfers_copy_and_move_event_handles_with_shared_signal_state()
    -> Result<(), Box<dyn Error>> {
        let server_process = process_id(1)?;
        let client_process = process_id(2)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(client_process, 0x10000)?;

        let server_port = kernel.manage_named_port("test:event-handles", 2)?;
        kernel.set_current_process(client_process)?;
        let client_session = kernel.connect_to_named_port("test:event-handles")?;
        let copy_event = kernel.create_event(EventResetMode::Manual)?;
        let move_event = kernel.create_event(EventResetMode::Manual)?;
        kernel.set_current_process(server_process)?;
        let server_session = kernel.accept_session(server_port)?;

        let mut server_memory = GuestMemory::try_new(0x10000)?;
        for address in [0x2000, 0x3000, 0x4000] {
            server_memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        }
        server_memory.write_u32(0x4000, server_session)?;

        let mut client_memory = GuestMemory::try_new(0x10000)?;
        for address in [0x2000, 0x3000] {
            client_memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        }

        let mut server_cpu = Aarch64Cpu::new(0);
        let mut client_cpu = Aarch64Cpu::new(0);
        let server_thread = kernel.create_thread(thread_info(0x100, 20))?;
        kernel.set_thread_local_region(server_thread, 0x2000)?;
        kernel.start_thread(server_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(server_thread));

        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, 0)?;
        server_cpu.set_register(4, u64::MAX)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Reschedule
        );

        kernel.set_current_process(client_process)?;
        let client_thread = kernel.create_thread(thread_info(0x100, 10))?;
        kernel.set_thread_local_region(client_thread, 0x2000)?;
        kernel.start_thread(client_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(client_thread));

        let request = cmif_message_with_handles(b"SFCI", 0x72, copy_event.raw(), move_event.raw());
        client_memory.write(0x2000, &request)?;
        client_cpu.set_register(0, u64::from(client_session))?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_SEND_SYNC_REQUEST,
                &mut client_cpu,
                &mut client_memory,
            )?,
            super::SvcAction::Reschedule
        );
        assert_eq!(kernel.current_thread, Some(server_thread));

        kernel.complete_pending_ipc(&mut server_cpu, &mut server_memory)?;
        let mut received = vec![0_u8; 0x100];
        server_memory.read(0x2000, &mut received)?;
        let received_copy = EventHandle(u32::from_le_bytes(received[12..16].try_into()?));
        let received_move = EventHandle(u32::from_le_bytes(received[16..20].try_into()?));
        assert_ne!(received_copy, copy_event);
        assert_ne!(received_move, move_event);
        assert!(kernel.event_handle_owners.contains_key(&received_copy));
        assert!(kernel.event_handle_owners.contains_key(&received_move));

        kernel.signal_event(received_copy)?;
        assert_eq!(kernel.events.len(), 2);
        assert_eq!(
            kernel.event_handle_aliases.get(&received_copy),
            Some(&copy_event)
        );
        assert_eq!(
            kernel.event_handle_aliases.get(&received_move),
            Some(&move_event)
        );

        server_memory.write(0x2000, &cmif_message(b"SFCO", 0))?;
        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, u64::from(server_session))?;
        server_cpu.set_register(4, 0)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Returned
        );

        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        kernel.complete_pending_ipc(&mut client_cpu, &mut client_memory)?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));

        client_memory.write_u32(0x3000, copy_event.raw())?;
        client_cpu.set_register(1, 0x3000)?;
        client_cpu.set_register(2, 1)?;
        client_cpu.set_register(3, 0)?;
        kernel.dispatch_svc_with_memory(
            SVC_WAIT_SYNCHRONIZATION,
            &mut client_cpu,
            &mut client_memory,
        )?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        assert_eq!(client_cpu.register(1), Some(0));

        kernel.set_current_process(server_process)?;
        kernel.clear_event(received_copy)?;
        client_cpu.set_register(0, u64::from(received_copy.raw()))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut client_cpu)?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        client_cpu.set_register(0, u64::from(received_move.raw()))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut client_cpu)?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));

        kernel.set_current_process(client_process)?;
        client_cpu.set_register(0, u64::from(move_event.raw()))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut client_cpu)?;
        assert_eq!(
            client_cpu.register(0),
            Some(u64::from(RESULT_INVALID_HANDLE))
        );
        client_memory.write_u32(0x3000, copy_event.raw())?;
        client_cpu.set_register(1, 0x3000)?;
        client_cpu.set_register(2, 1)?;
        client_cpu.set_register(3, 0)?;
        kernel.dispatch_svc_with_memory(
            SVC_WAIT_SYNCHRONIZATION,
            &mut client_cpu,
            &mut client_memory,
        )?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_TIMEOUT)));

        client_cpu.set_register(0, u64::from(copy_event.raw()))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut client_cpu)?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        assert!(kernel.events.is_empty());
        assert!(kernel.event_handle_owners.is_empty());
        Ok(())
    }

    #[test]
    fn synchronous_ipc_maps_send_receive_and_exchange_buffers_and_cleans_them_up()
    -> Result<(), Box<dyn Error>> {
        let server_process = process_id(1)?;
        let client_process = process_id(2)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(client_process, 0x10000)?;

        let server_port = kernel.manage_named_port("test:buffers", 2)?;
        kernel.set_current_process(client_process)?;
        let client_session = kernel.connect_to_named_port("test:buffers")?;
        kernel.set_current_process(server_process)?;
        let server_session = kernel.accept_session(server_port)?;

        let mut server_memory = GuestMemory::try_new(0x20000)?;
        for address in [0x2000, 0x3000, 0x4000] {
            server_memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        }
        server_memory.write_u32(0x4000, server_session)?;

        let mut client_memory = GuestMemory::try_new(0x20000)?;
        for address in [0x2000, 0x5000, 0x6000, 0x7000] {
            client_memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        }
        client_memory.write(0x5000, b"senddata")?;
        client_memory.write(0x7000, b"exchange")?;

        let mut server_cpu = Aarch64Cpu::new(0);
        let mut client_cpu = Aarch64Cpu::new(0);
        kernel.set_current_process(server_process)?;
        let server_thread = kernel.create_thread(thread_info(0x100, 20))?;
        kernel.set_thread_local_region(server_thread, 0x2000)?;
        kernel.start_thread(server_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(server_thread));

        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, 0)?;
        server_cpu.set_register(4, u64::MAX)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Reschedule
        );

        kernel.set_current_process(client_process)?;
        let client_thread = kernel.create_thread(thread_info(0x100, 10))?;
        kernel.set_thread_local_region(client_thread, 0x2000)?;
        kernel.start_thread(client_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(client_thread));

        let request = cmif_message_with_map_buffers(
            b"SFCI",
            0x2B,
            &[(0x5000, 8, 0)],
            &[(0x6000, 8, 0)],
            &[(0x7000, 8, 0)],
        );
        client_memory.write(0x2000, &request)?;
        client_cpu.set_register(0, u64::from(client_session))?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_SEND_SYNC_REQUEST,
                &mut client_cpu,
                &mut client_memory,
            )?,
            super::SvcAction::Reschedule
        );
        assert_eq!(kernel.current_thread, Some(server_thread));

        kernel.complete_pending_ipc(&mut server_cpu, &mut server_memory)?;
        assert_eq!(server_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        let mut received = vec![0_u8; 0x100];
        server_memory.read(0x2000, &mut received)?;
        let parsed = super::ipc::HipcMessage::parse(&received)?;
        assert_eq!(parsed.map_descriptors.len(), 3);
        let send_address = parsed.map_descriptors[0].address;
        let receive_address = parsed.map_descriptors[1].address;
        let exchange_address = parsed.map_descriptors[2].address;
        assert_ne!(send_address, 0x5000);
        assert_ne!(receive_address, 0x6000);
        assert_ne!(exchange_address, 0x7000);

        let mut input = [0_u8; 8];
        server_memory.read(send_address, &mut input)?;
        assert_eq!(&input, b"senddata");
        server_memory.read(exchange_address, &mut input)?;
        assert_eq!(&input, b"exchange");
        assert!(server_memory.write(send_address, b"overwrite").is_err());
        server_memory.write(receive_address, b"recvdata")?;
        server_memory.write(exchange_address, b"changed!")?;

        let response = cmif_message_with_map_buffers(b"SFCO", 0, &[], &[], &[]);
        server_memory.write(0x2000, &response)?;
        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, u64::from(server_session))?;
        server_cpu.set_register(4, 0)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Returned
        );
        assert_eq!(server_cpu.register(0), Some(u64::from(RESULT_TIMEOUT)));
        assert_eq!(server_memory.query_region(send_address)?.memory_state, 0);
        assert_eq!(server_memory.query_region(receive_address)?.memory_state, 0);
        assert_eq!(
            server_memory.query_region(exchange_address)?.memory_state,
            0
        );

        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        kernel.complete_pending_ipc(&mut client_cpu, &mut client_memory)?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        let mut output = [0_u8; 8];
        client_memory.read(0x5000, &mut output)?;
        assert_eq!(&output, b"senddata");
        client_memory.read(0x6000, &mut output)?;
        assert_eq!(&output, b"recvdata");
        client_memory.read(0x7000, &mut output)?;
        assert_eq!(&output, b"changed!");

        Ok(())
    }

    #[test]
    fn synchronous_ipc_copies_pointer_buffers_through_server_and_client_receive_lists()
    -> Result<(), Box<dyn Error>> {
        let server_process = process_id(1)?;
        let client_process = process_id(2)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(client_process, 0x10000)?;

        let server_port = kernel.manage_named_port("test:pointer", 2)?;
        kernel.set_current_process(client_process)?;
        let client_session = kernel.connect_to_named_port("test:pointer")?;
        kernel.set_current_process(server_process)?;
        let server_session = kernel.accept_session(server_port)?;

        let mut server_memory = GuestMemory::try_new(0x20000)?;
        for address in [0x2000, 0x3000, 0x4000, 0x6000] {
            server_memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        }
        server_memory.write_u32(0x4000, server_session)?;
        // The server advertises an in-message-buffer ReceiveList before blocking.
        server_memory.write_u32(0x2000, 0)?;
        server_memory.write_u32(0x2004, 1 << 10)?;

        let mut client_memory = GuestMemory::try_new(0x20000)?;
        for address in [0x2000, 0x5000] {
            client_memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        }
        client_memory.write(0x5000, b"client!!")?;

        let mut server_cpu = Aarch64Cpu::new(0);
        let mut client_cpu = Aarch64Cpu::new(0);
        kernel.set_current_process(server_process)?;
        let server_thread = kernel.create_thread(thread_info(0x100, 20))?;
        kernel.set_thread_local_region(server_thread, 0x2000)?;
        kernel.start_thread(server_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(server_thread));

        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, 0)?;
        server_cpu.set_register(4, u64::MAX)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Reschedule
        );

        kernel.set_current_process(client_process)?;
        let client_thread = kernel.create_thread(thread_info(0x100, 10))?;
        kernel.set_thread_local_region(client_thread, 0x2000)?;
        kernel.start_thread(client_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(client_thread));

        let request = cmif_message_with_pointer(b"SFCI", 0x31, 0x5000, 8, 1);
        client_memory.write(0x2000, &request)?;
        client_cpu.set_register(0, u64::from(client_session))?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_SEND_SYNC_REQUEST,
                &mut client_cpu,
                &mut client_memory,
            )?,
            super::SvcAction::Reschedule
        );
        assert_eq!(kernel.current_thread, Some(server_thread));

        kernel.complete_pending_ipc(&mut server_cpu, &mut server_memory)?;
        let mut server_message = vec![0_u8; 0x100];
        server_memory.read(0x2000, &mut server_message)?;
        let received_hipc = super::ipc::HipcMessage::parse(&server_message)?;
        assert_eq!(received_hipc.pointer_descriptors.len(), 1);
        assert_eq!(received_hipc.pointer_descriptors[0].address, 0x2020);
        let mut input = [0_u8; 8];
        server_memory.read(0x2020, &mut input)?;
        assert_eq!(&input, b"client!!");

        server_memory.write(0x6000, b"server!!")?;
        let response = cmif_message_with_pointer(b"SFCO", 0, 0x6000, 8, 0);
        server_memory.write(0x2000, &response)?;
        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, u64::from(server_session))?;
        server_cpu.set_register(4, 0)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Returned
        );

        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        kernel.complete_pending_ipc(&mut client_cpu, &mut client_memory)?;
        let mut client_message = vec![0_u8; 0x100];
        client_memory.read(0x2000, &mut client_message)?;
        let returned_hipc = super::ipc::HipcMessage::parse(&client_message)?;
        assert_eq!(returned_hipc.pointer_descriptors.len(), 1);
        assert_eq!(returned_hipc.pointer_descriptors[0].address, 0x2020);
        let mut output = [0_u8; 8];
        client_memory.read(0x2020, &mut output)?;
        assert_eq!(&output, b"server!!");
        Ok(())
    }

    #[test]
    fn hipc_manager_convert_current_object_to_domain_transitions_session()
    -> Result<(), Box<dyn Error>> {
        let server_process = process_id(1)?;
        let client_process = process_id(2)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(client_process, 0x10000)?;
        let server_port = kernel.manage_named_port("test:manager-domain", 2)?;
        kernel.set_current_process(client_process)?;
        let client_session = kernel.connect_to_named_port("test:manager-domain")?;
        kernel.set_current_process(server_process)?;
        let server_session = kernel.accept_session(server_port)?;

        let mut client_memory = GuestMemory::try_new(0x10000)?;
        client_memory.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        let mut manager_request = cmif_message(b"SFCI", 0);
        manager_request[0..2].copy_from_slice(&3_u16.to_le_bytes());
        client_memory.write(0x2000, &manager_request)?;
        let mut client_cpu = Aarch64Cpu::new(0);

        kernel.set_current_process(client_process)?;
        let client_thread = kernel.create_thread(thread_info(0x100, 10))?;
        kernel.set_thread_local_region(client_thread, 0x2000)?;
        kernel.start_thread(client_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        client_cpu.set_register(0, u64::from(client_session))?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_SEND_SYNC_REQUEST,
                &mut client_cpu,
                &mut client_memory,
            )?,
            super::SvcAction::Returned
        );
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));

        let mut response = vec![0_u8; 0x100];
        client_memory.read(0x2000, &mut response)?;
        let hipc = super::ipc::HipcMessage::parse(&response)?;
        assert_eq!(hipc.message_type, 1);
        assert_eq!(&hipc.raw_data[0..4], b"SFCO");
        assert_eq!(u32::from_le_bytes(hipc.raw_data[16..20].try_into()?), 1);
        kernel.set_current_process(server_process)?;
        assert!(kernel.domain_object_exists(server_session, 1));
        assert_eq!(kernel.convert_session_to_domain(server_session)?, 1);
        Ok(())
    }

    #[test]
    fn domain_release_svc_releases_child_and_root_objects_with_domain_reply()
    -> Result<(), Box<dyn Error>> {
        let server_process = process_id(1)?;
        let client_process = process_id(2)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(client_process, 0x10000)?;
        let server_port = kernel.manage_named_port("test:domain-release", 2)?;

        kernel.set_current_process(client_process)?;
        let client_session = kernel.connect_to_named_port("test:domain-release")?;
        kernel.set_current_process(server_process)?;
        let server_session = kernel.accept_session(server_port)?;
        assert_eq!(kernel.convert_session_to_domain(server_session)?, 1);
        let child_object = kernel.register_domain_object(server_session)?;
        assert_eq!(child_object, 2);

        let mut client_memory = GuestMemory::try_new(0x10000)?;
        client_memory.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        let mut client_cpu = Aarch64Cpu::new(0);
        kernel.set_current_process(client_process)?;
        let client_thread = kernel.create_thread(thread_info(0x100, 10))?;
        kernel.set_thread_local_region(client_thread, 0x2000)?;
        kernel.start_thread(client_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(client_thread));

        let release_child = cmif_domain_release(child_object);
        client_memory.write(0x2000, &release_child)?;
        client_cpu.set_register(0, u64::from(client_session))?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_SEND_SYNC_REQUEST,
                &mut client_cpu,
                &mut client_memory,
            )?,
            super::SvcAction::Returned
        );
        assert_eq!(kernel.current_thread, Some(client_thread));
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));

        let mut response_message = vec![0_u8; 0x100];
        client_memory.read(0x2000, &mut response_message)?;
        let response_hipc = super::ipc::HipcMessage::parse(&response_message)?;
        let response = super::ipc::CmifDomainResponse::parse(response_hipc.raw_data)?;
        assert_eq!(response.result_code, RESULT_SUCCESS);
        assert!(response.output_parameters.is_empty());
        assert!(response.output_objects.is_empty());

        kernel.set_current_process(server_process)?;
        assert!(kernel.domain_object_exists(server_session, 1));
        assert!(!kernel.domain_object_exists(server_session, child_object));

        kernel.set_current_process(client_process)?;
        let release_root = cmif_domain_release(1);
        client_memory.write(0x2000, &release_root)?;
        client_cpu.set_register(0, u64::from(client_session))?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_SEND_SYNC_REQUEST,
                &mut client_cpu,
                &mut client_memory,
            )?,
            super::SvcAction::Returned
        );
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));

        kernel.set_current_process(server_process)?;
        assert!(!kernel.domain_object_exists(server_session, 1));
        assert_eq!(
            kernel
                .sessions
                .iter()
                .find(|session| session.server_handle == server_session)
                .map(|session| session.domain_enabled),
            Some(false)
        );
        Ok(())
    }

    #[test]
    fn domain_invoke_validates_input_objects_and_returns_registered_objects()
    -> Result<(), Box<dyn Error>> {
        let server_process = process_id(1)?;
        let client_process = process_id(2)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(client_process, 0x10000)?;
        let server_port = kernel.manage_named_port("test:domain", 2)?;
        kernel.set_current_process(client_process)?;
        let client_session = kernel.connect_to_named_port("test:domain")?;
        kernel.set_current_process(server_process)?;
        let server_session = kernel.accept_session(server_port)?;

        assert_eq!(kernel.convert_session_to_domain(server_session)?, 1);
        let child_object = kernel.register_domain_object(server_session)?;
        assert_eq!(child_object, 2);
        assert!(kernel.domain_object_exists(server_session, 1));
        assert!(kernel.domain_object_exists(server_session, child_object));

        let mut server_memory = GuestMemory::try_new(0x10000)?;
        for address in [0x2000, 0x3000, 0x4000] {
            server_memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        }
        server_memory.write_u32(0x4000, server_session)?;
        let mut client_memory = GuestMemory::try_new(0x10000)?;
        client_memory.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        server_memory.write_u32(0x2004, 0)?;

        let mut server_cpu = Aarch64Cpu::new(0);
        let mut client_cpu = Aarch64Cpu::new(0);
        kernel.set_current_process(server_process)?;
        let server_thread = kernel.create_thread(thread_info(0x100, 20))?;
        kernel.set_thread_local_region(server_thread, 0x2000)?;
        kernel.start_thread(server_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(server_thread));

        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, 0)?;
        server_cpu.set_register(4, u64::MAX)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Reschedule
        );

        kernel.set_current_process(client_process)?;
        let client_thread = kernel.create_thread(thread_info(0x100, 10))?;
        kernel.set_thread_local_region(client_thread, 0x2000)?;
        kernel.start_thread(client_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(client_thread));

        let request = cmif_domain_invoke(0x21, 1, child_object);
        client_memory.write(0x2000, &request)?;
        client_cpu.set_register(0, u64::from(client_session))?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_SEND_SYNC_REQUEST,
                &mut client_cpu,
                &mut client_memory,
            )?,
            super::SvcAction::Reschedule
        );
        assert_eq!(kernel.current_thread, Some(server_thread));

        kernel.complete_pending_ipc(&mut server_cpu, &mut server_memory)?;
        let mut received = vec![0_u8; 0x100];
        server_memory.read(0x2000, &mut received)?;
        let hipc = super::ipc::HipcMessage::parse(&received)?;
        let cmif = super::ipc::CmifRequest::parse(&hipc)?;
        assert!(cmif.is_domain);
        assert_eq!(cmif.domain_object_id, Some(1));
        assert_eq!(cmif.domain_input_objects, vec![child_object]);
        assert_eq!(cmif.method_id, 0x21);

        let response = cmif_domain_response(child_object);
        server_memory.write(0x2000, &response)?;
        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, u64::from(server_session))?;
        server_cpu.set_register(4, 0)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Returned
        );

        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        kernel.complete_pending_ipc(&mut client_cpu, &mut client_memory)?;
        let mut returned = vec![0_u8; 0x100];
        client_memory.read(0x2000, &mut returned)?;
        let returned_hipc = super::ipc::HipcMessage::parse(&returned)?;
        let domain_reply = super::ipc::CmifDomainResponse::parse(returned_hipc.raw_data)?;
        assert_eq!(domain_reply.result_code, 0);
        assert_eq!(domain_reply.output_objects, vec![child_object]);

        kernel.set_current_process(server_process)?;
        assert!(kernel.domain_object_exists(server_session, child_object));
        kernel.release_domain_object(server_session, child_object)?;
        assert!(!kernel.domain_object_exists(server_session, child_object));
        assert!(kernel.domain_object_exists(server_session, 1));
        Ok(())
    }

    #[test]
    fn send_sync_request_with_user_buffer_copies_reply_into_custom_buffer()
    -> Result<(), Box<dyn Error>> {
        let server_process = process_id(1)?;
        let client_process = process_id(2)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(client_process, 0x10000)?;
        let server_port = kernel.manage_named_port("test:userbuffer-sync", 2)?;
        kernel.set_current_process(client_process)?;
        let client_session = kernel.connect_to_named_port("test:userbuffer-sync")?;
        kernel.set_current_process(server_process)?;
        let server_session = kernel.accept_session(server_port)?;

        let mut server_memory = GuestMemory::try_new(0x20000)?;
        for address in [0x2000, 0x3000, 0x4000] {
            server_memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        }
        server_memory.write_u32(0x4000, server_session)?;
        let mut client_memory = GuestMemory::try_new(0x20000)?;
        client_memory.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        client_memory.reserve_memory_state(0x10000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        client_memory.write(0x10000, &cmif_message(b"SFCI", 0x41))?;

        let mut server_cpu = Aarch64Cpu::new(0);
        let mut client_cpu = Aarch64Cpu::new(0);
        kernel.set_current_process(server_process)?;
        let server_thread = kernel.create_thread(thread_info(0x100, 20))?;
        kernel.set_thread_local_region(server_thread, 0x2000)?;
        kernel.start_thread(server_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(server_thread));

        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, 0)?;
        server_cpu.set_register(4, u64::MAX)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Reschedule
        );

        kernel.set_current_process(client_process)?;
        let client_thread = kernel.create_thread(thread_info(0x100, 10))?;
        kernel.set_thread_local_region(client_thread, 0x2000)?;
        kernel.start_thread(client_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        client_cpu.set_register(0, 0x10000)?;
        client_cpu.set_register(1, PAGE_SIZE as u64)?;
        client_cpu.set_register(2, u64::from(client_session))?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_SEND_SYNC_REQUEST_WITH_USER_BUFFER,
                &mut client_cpu,
                &mut client_memory,
            )?,
            super::SvcAction::Reschedule
        );
        assert_eq!(kernel.current_thread, Some(server_thread));

        kernel.complete_pending_ipc(&mut server_cpu, &mut server_memory)?;
        let mut server_request = vec![0_u8; 0x100];
        server_memory.read(0x2000, &mut server_request)?;
        assert_eq!(&server_request[16..20], b"SFCI");
        assert_eq!(u32::from_le_bytes(server_request[24..28].try_into()?), 0x41);

        server_memory.write(0x2000, &cmif_message(b"SFCO", 0))?;
        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, u64::from(server_session))?;
        server_cpu.set_register(4, 0)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Returned
        );
        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        kernel.complete_pending_ipc(&mut client_cpu, &mut client_memory)?;
        let mut client_reply = vec![0_u8; 0x100];
        client_memory.read(0x10000, &mut client_reply)?;
        assert_eq!(&client_reply[16..20], b"SFCO");
        assert_eq!(u32::from_le_bytes(client_reply[24..28].try_into()?), 0);
        Ok(())
    }

    #[test]
    fn send_async_request_with_user_buffer_signals_event_after_reply_copyback()
    -> Result<(), Box<dyn Error>> {
        let server_process = process_id(1)?;
        let client_process = process_id(2)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(client_process, 0x10000)?;
        let server_port = kernel.manage_named_port("test:userbuffer-async", 2)?;
        kernel.set_current_process(client_process)?;
        let client_session = kernel.connect_to_named_port("test:userbuffer-async")?;
        kernel.set_current_process(server_process)?;
        let server_session = kernel.accept_session(server_port)?;

        let mut server_memory = GuestMemory::try_new(0x20000)?;
        for address in [0x2000, 0x3000, 0x4000] {
            server_memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        }
        server_memory.write_u32(0x4000, server_session)?;
        let mut client_memory = GuestMemory::try_new(0x20000)?;
        for address in [0x2000, 0x3000, 0x4000, 0x10000] {
            client_memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        }
        client_memory.write(0x10000, &cmif_message(b"SFCI", 0x42))?;

        let mut server_cpu = Aarch64Cpu::new(0);
        let mut client_cpu = Aarch64Cpu::new(0);
        kernel.set_current_process(server_process)?;
        let server_thread = kernel.create_thread(thread_info(0x100, 20))?;
        kernel.set_thread_local_region(server_thread, 0x2000)?;
        kernel.start_thread(server_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(server_thread));
        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, 0)?;
        server_cpu.set_register(4, u64::MAX)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Reschedule
        );

        kernel.set_current_process(client_process)?;
        let client_thread = kernel.create_thread(thread_info(0x100, 10))?;
        kernel.set_thread_local_region(client_thread, 0x2000)?;
        kernel.start_thread(client_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        client_cpu.set_register(1, 0x10000)?;
        client_cpu.set_register(2, PAGE_SIZE as u64)?;
        client_cpu.set_register(3, u64::from(client_session))?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_SEND_ASYNC_REQUEST_WITH_USER_BUFFER,
                &mut client_cpu,
                &mut client_memory,
            )?,
            super::SvcAction::Returned
        );
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        let event_handle = client_cpu.register(1).unwrap_or_default() as u32;
        assert_ne!(event_handle, 0);

        client_memory.write_u32(0x3000, event_handle)?;
        client_cpu.set_register(0, 0x4000)?;
        client_cpu.set_register(1, 0x3000)?;
        client_cpu.set_register(2, 1)?;
        client_cpu.set_register(3, u64::MAX)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_WAIT_SYNCHRONIZATION,
                &mut client_cpu,
                &mut client_memory,
            )?,
            super::SvcAction::Reschedule
        );
        assert_eq!(kernel.current_thread, Some(server_thread));

        kernel.complete_pending_ipc(&mut server_cpu, &mut server_memory)?;
        let mut server_request = vec![0_u8; 0x100];
        server_memory.read(0x2000, &mut server_request)?;
        assert_eq!(&server_request[16..20], b"SFCI");
        assert_eq!(u32::from_le_bytes(server_request[24..28].try_into()?), 0x42);

        server_memory.write(0x2000, &cmif_message(b"SFCO", 0))?;
        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, u64::from(server_session))?;
        server_cpu.set_register(4, 0)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Returned
        );
        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        kernel.complete_pending_ipc(&mut client_cpu, &mut client_memory)?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        assert_eq!(client_cpu.register(1), Some(0));
        let mut client_reply = vec![0_u8; 0x100];
        client_memory.read(0x10000, &mut client_reply)?;
        assert_eq!(&client_reply[16..20], b"SFCO");
        assert_eq!(u32::from_le_bytes(client_reply[24..28].try_into()?), 0);

        client_cpu.set_register(0, u64::from(event_handle))?;
        kernel.dispatch_svc(SVC_CLOSE_HANDLE, &mut client_cpu)?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_SUCCESS)));
        Ok(())
    }

    #[test]
    fn cancel_synchronization_removes_queued_ipc_request_and_releases_quota()
    -> Result<(), Box<dyn Error>> {
        let server_process = process_id(1)?;
        let client_process = process_id(2)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(client_process, 0x10000)?;
        let server_port = kernel.manage_named_port("test:cancel-queued", 2)?;
        kernel.set_current_process(client_process)?;
        let client_session = kernel.connect_to_named_port("test:cancel-queued")?;
        kernel.set_current_process(server_process)?;
        let _server_session = kernel.accept_session(server_port)?;

        let mut client_memory = GuestMemory::try_new(0x10000)?;
        client_memory.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        client_memory.write(0x2000, &cmif_message(b"SFCI", 0x51))?;
        let mut client_cpu = Aarch64Cpu::new(0);
        kernel.set_current_process(client_process)?;
        let client_thread = kernel.create_thread(thread_info(0x100, 10))?;
        kernel.set_thread_local_region(client_thread, 0x2000)?;
        kernel.start_thread(client_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        assert_eq!(
            kernel.send_sync_request(client_session, &mut client_cpu, &mut client_memory)?,
            super::SvcAction::Reschedule
        );
        assert_eq!(
            kernel
                .threads
                .get(&client_thread)
                .map(|thread| thread.state),
            Some(super::ThreadState::Waiting(super::WaitReason::Ipc))
        );
        assert_eq!(kernel.sessions[0].pending_requests.len(), 1);
        assert!(kernel.sessions[0].active_request.is_none());

        kernel.cancel_synchronization(client_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        kernel.complete_pending_ipc(&mut client_cpu, &mut client_memory)?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_INTERRUPTED)));
        assert!(kernel.sessions[0].pending_requests.is_empty());
        assert!(kernel.sessions[0].active_request.is_none());
        Ok(())
    }

    #[test]
    fn cancel_synchronization_defers_active_ipc_cleanup_until_server_reply()
    -> Result<(), Box<dyn Error>> {
        let server_process = process_id(1)?;
        let client_process = process_id(2)?;
        let mut kernel = Kernel::new(0);
        kernel.create_process(client_process, 0x10000)?;
        let server_port = kernel.manage_named_port("test:cancel-active", 2)?;
        kernel.set_current_process(client_process)?;
        let client_session = kernel.connect_to_named_port("test:cancel-active")?;
        kernel.set_current_process(server_process)?;
        let server_session = kernel.accept_session(server_port)?;

        let mut server_memory = GuestMemory::try_new(0x10000)?;
        for address in [0x2000, 0x3000, 0x4000] {
            server_memory.reserve_memory_state(address, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        }
        server_memory.write_u32(0x4000, server_session)?;
        let mut client_memory = GuestMemory::try_new(0x10000)?;
        client_memory.reserve_memory_state(0x2000, PAGE_SIZE, MEMORY_STATE_HEAP)?;
        client_memory.write(0x2000, &cmif_message(b"SFCI", 0x52))?;

        let mut server_cpu = Aarch64Cpu::new(0);
        let mut client_cpu = Aarch64Cpu::new(0);
        kernel.set_current_process(server_process)?;
        let server_thread = kernel.create_thread(thread_info(0x100, 20))?;
        kernel.set_thread_local_region(server_thread, 0x2000)?;
        kernel.start_thread(server_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(server_thread));
        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, 0)?;
        server_cpu.set_register(4, u64::MAX)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Reschedule
        );

        kernel.set_current_process(client_process)?;
        let client_thread = kernel.create_thread(thread_info(0x100, 10))?;
        kernel.set_thread_local_region(client_thread, 0x2000)?;
        kernel.start_thread(client_thread)?;
        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        assert_eq!(
            kernel.send_sync_request(client_session, &mut client_cpu, &mut client_memory)?,
            super::SvcAction::Reschedule
        );
        assert_eq!(kernel.current_thread, Some(server_thread));
        kernel.complete_pending_ipc(&mut server_cpu, &mut server_memory)?;
        assert!(kernel.sessions[0].active_request.is_some());

        kernel.cancel_synchronization(client_thread)?;
        assert_eq!(
            kernel
                .threads
                .get(&client_thread)
                .map(|thread| thread.state),
            Some(super::ThreadState::Runnable)
        );
        server_memory.write(0x2000, &cmif_message(b"SFCO", 0))?;
        server_cpu.set_register(0, 0x3000)?;
        server_cpu.set_register(1, 0x4000)?;
        server_cpu.set_register(2, 1)?;
        server_cpu.set_register(3, u64::from(server_session))?;
        server_cpu.set_register(4, 0)?;
        assert_eq!(
            kernel.dispatch_svc_with_memory(
                SVC_REPLY_AND_RECEIVE,
                &mut server_cpu,
                &mut server_memory,
            )?,
            super::SvcAction::Returned
        );
        assert!(kernel.sessions[0].active_request.is_none());
        assert_eq!(kernel.schedule_next()?, Some(client_thread));
        kernel.complete_pending_ipc(&mut client_cpu, &mut client_memory)?;
        assert_eq!(client_cpu.register(0), Some(u64::from(RESULT_INTERRUPTED)));
        let mut client_message = vec![0_u8; 0x100];
        client_memory.read(0x2000, &mut client_message)?;
        assert_eq!(&client_message[16..20], b"SFCI");
        Ok(())
    }
}
