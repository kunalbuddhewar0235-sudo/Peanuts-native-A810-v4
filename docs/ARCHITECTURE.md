# Architecture

## Layering

1. `common`: shared IDs, errors, logging abstractions, and checked arithmetic.
2. `memory`: guest address spaces, page backing, permissions, shared/transfer memory.
3. `cpu`: AArch64 interpreter and architectural state; JIT is a later milestone.
4. `kernel`: SVC dispatch, threads, synchronization, HIPC/CMIF, and HLE service registry.
5. `loader`: bounded parsers for NRO/NSO/NCA/NSP/XCI metadata and content layouts.
6. `crypto`: AES-128 primitives and key-provider interfaces; secrets stay outside the repository.
7. `gpu`: Maxwell command decoding, typed shader IR, SPIR-V generation, Vulkan backend.
8. `audio`: audio scheduling, backend abstraction, Opus decode integration.
9. `frontend`: window, input, UI, and presentation integration.
10. `test-support`: synthetic guest workloads and deterministic fixtures.

## Safety invariants

- Validate all guest-controlled lengths, offsets, alignment, and address ranges before access.
- Use checked arithmetic for file offsets, guest addresses, and allocation sizes.
- Do not publish partially initialized GPU resources.
- Keep GPU resources alive until their completion fences signal.
- Never log key material or persist decrypted content unintentionally.
- Keep host allocations bounded and make allocation failure explicit.

## Implemented baseline

### Guest memory
- The guest address space is limited to 4 GiB and is sparse: 4 KiB pages are allocated only when written.
- A fallibly allocated two-level backing directory avoids allocating a flat 4 GiB buffer.
- Guest ranges are checked for overflow and bounds before access. Missing pages read as zero.
- A write validates its full range and allocates all missing data pages before modifying guest bytes.
- Physical page data is stored separately from guest page-table entries; each virtual page maps to a physical-frame index.
- Per-page R/W/X permission bits are enforced on reads, writes, and instruction fetch. Attributes model Uncached (0x08), PermissionLocked (0x10), and the MapMemory borrowed-source marker (0x01).
- Shared-memory objects retain shared page references across guest address spaces. Object data is sparse: mapped pages read as zero until the first write commits their 4 KiB contents. Creator mappings use the local permission mask; remote mappings use the remote permission mask. Mapping references are released on explicit unmap or address-space teardown.
- TransferMemory captures references to an existing fully backed guest range, rejects executable/write-only rights, saves original per-page permissions, reprotects the source range, and sets the borrowed-memory attribute. MapTransferMemory/UnmapTransferMemory map and release the same frames in another address space, requiring exact creation size and permissions. CloseHandle restores the source permissions and clears the marker once all mappings are gone.
- MapMemory creates destination entries that reference the same physical frames as the source. It protects source pages with no access permissions and marks them borrowed. UnmapMemory validates the exact source/destination pair, removes destination entries, restores source permissions, and supports partial unmapping.
- `query_region` coalesces contiguous page metadata when permissions, attributes, and mapping role match; it is not a full Horizon memory-block map.

### AArch64 interpreter subset
- Architectural state includes x0-x30, SP, PC, and NZCV.
- Implemented instructions: NOP; MOVN/MOVZ/MOVK; ADD/SUB immediate and shifted-register; logical shifted-register; ADR/ADRP; B/BL, B.cond, CBZ/CBNZ; BR/BLR/RET; unsigned-offset 8-, 16-, 32-, and 64-bit LDR/STR; SVC.
- Instruction fetch uses execute-permission checks. Unsupported encodings return explicit errors rather than silently acting as no-ops.
- This subset is a bring-up foundation, not complete ARMv8-A execution.

## Implemented Horizon kernel foundation

### SVC instruction path
- SVC instruction traps are returned as a distinct CPU step outcome, preserving the syscall immediate and instruction address.
- `Kernel::step_guest` routes SVC traps into the dispatcher. Completed synchronization results are written into the resumed thread's X0/X1 registers.

### Implemented syscall subset
- Memory/process: 0x01 SetHeapSize, 0x02 SetMemoryPermission, 0x03 SetMemoryAttribute, 0x04 MapMemory, 0x05 UnmapMemory, 0x06 QueryMemory, 0x07 ExitProcess.
- Thread: 0x08 CreateThread, 0x09 StartThread, 0x0A ExitThread, 0x0B SleepThread, 0x0C GetThreadPriority, 0x0D SetThreadPriority, 0x0E GetThreadCoreMask, 0x0F SetThreadCoreMask, 0x10 GetCurrentProcessorNumber.
- Event/synchronization: 0x11 SignalEvent, 0x12 ClearEvent, 0x17 ResetSignal, 0x18 WaitSynchronization, 0x19 CancelSynchronization, 0x1A ArbitrateLock, 0x1B ArbitrateUnlock, 0x1C WaitProcessWideKeyAtomic, 0x1D SignalProcessWideKey.
- Memory objects: 0x13 MapSharedMemory, 0x14 UnmapSharedMemory, 0x15 CreateTransferMemory, 0x16 CloseHandle, 0x50 CreateSharedMemory, 0x51 MapTransferMemory, 0x52 UnmapTransferMemory. CreateSharedMemory and CreateTransferMemory return the new object handle in W1.

### Thread and synchronization model
- Thread states include Created, Runnable, Running, Waiting, and Terminated.
- Scheduling uses lower-number-is-higher priority with FIFO order among ties and core-affinity filtering.
- Sleep and synchronization timeouts use a monotonic nanosecond clock.
- Mutexes provide FIFO wait queues and direct owner hand-off.
- ArbitrateLock waits on the matching W0 wait-tag plus WAITERS bit at the X1 address and queues the W2 self-tag. ArbitrateUnlock hands off to the highest-priority waiter at that address.
- WaitProcessWideKeyAtomic uses X0 as the process-wide condition-key address, X1 as the mutex/tag address, W2 as the self-tag, and X3 as the timeout. It queues the waiter by key address and releases the mutex. SignalProcessWideKey wakes the requested number of waiters, with non-positive counts waking all. Signaled and timed-out waiters reacquire the mutex before they resume.
- WaitSynchronization validates the supplied handle array, waits on supported event/thread objects, returns the first signaled index, and supports timeout and cancellation.
- CancelSynchronization interrupts a WaitSynchronization wait or marks the target thread so its next WaitSynchronization call returns an interrupted result. Event wait queues are cleaned up on completion, timeout, and cancellation.
- Process-wide-key timeout completion uses `advance_time_with_memory`, which has the guest address space available to reacquire the mutex. The plain `advance_time` method does not finish process-wide-key timeouts.

## Explicit compatibility gaps

- **MapMemory/UnmapMemory:** shared-frame aliasing, source protection, exact-pair validation, and partial unmapping are implemented. However, destination region constraints/state transitions are incomplete: modern firmware maps into the stack region (MemoryType 0x0B), but the current mapper does not enforce the stack-region address bounds or complete region-state rules. Legacy Alias Region behavior is also not modeled.
- **SetHeapSize:** currently tracks a bounded synthetic heap at a fixed base. It does not reproduce Horizon's ASLR-selected heap region, physical-page allocation, process resource-limit accounting, or memory-block state transitions.
- **SetMemoryPermission/SetMemoryAttribute:** the current model validates a restricted subset of permission/attribute values. Horizon memory-block flags such as CanReprotect, Locked, and Uncached interaction are not fully represented.
- **QueryMemory:** writes a 0x28-byte MemoryInfo-compatible layout, but PageInfo is currently returned as zero and IPC/device reference counts are not modeled. The complete Horizon memory-region map and exact region splitting/coalescing rules remain unfinished.
- **Shared/transfer memory:** CreateSharedMemory and its handle table, MapSharedMemory/UnmapSharedMemory, creator/remote-rights validation, coherent backing across separate `GuestMemory` instances, mapping reference counts, and address-space teardown are implemented. CreateTransferMemory reserves an existing range, reprotects it, and sets the borrowed-memory attribute. MapTransferMemory/UnmapTransferMemory share frames across address spaces and require exact creation size/permissions; CloseHandle restores the source permissions once all mappings are removed. Process-specific handle tables and cross-process handle delivery remain unimplemented.
- **Shared-memory accounting:** object page-reference arrays are allocated up front but page contents are committed lazily. Process resource limits, a shared-page quota, and complete Horizon allocation-state accounting are not implemented yet.
- **Synchronization SVCs:** the 0x1A-0x1D subset is implemented as a deterministic single-core model. Full tag validation, contention/race behavior under multi-core scheduling, cancellation of arbitration/CV waits, exact timeout edge cases, and process-wide-key reference counting are not yet modeled.
- **Kernel ABI:** the full Horizon Result-code mapping, handle ownership/rights table, wait-all semantics, complete thread context switching, and multi-core preemption remain unfinished.
- **Horizon HLE services:** HIPC/CMIF and services such as sm, fssrv, nvdrv, nvnflinger, hid, audren, and hwopus are architecture targets, not implemented services yet.

## Execution order

Build the CPU interpreter and guest memory model before adding JIT. Build command decoding and shader IR tests before Vulkan execution. Keep every subsystem independently testable.
