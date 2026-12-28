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
- Per-page R/W/X permission bits are enforced on reads, writes, and instruction fetch. Attributes currently model Uncached (0x08) and PermissionLocked (0x10).
- `query_region` coalesces contiguous page metadata when permissions and attributes match; it is not a full Horizon memory-block map.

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
- Memory/process: 0x01 SetHeapSize, 0x02 SetMemoryPermission, 0x03 SetMemoryAttribute, 0x06 QueryMemory, 0x07 ExitProcess.
- Thread: 0x08 CreateThread, 0x09 StartThread, 0x0A ExitThread, 0x0B SleepThread, 0x0C GetThreadPriority, 0x0D SetThreadPriority, 0x0E GetThreadCoreMask, 0x0F SetThreadCoreMask, 0x10 GetCurrentProcessorNumber.
- Event/synchronization: 0x11 SignalEvent, 0x12 ClearEvent, 0x17 ResetSignal, 0x18 WaitSynchronization, 0x19 CancelSynchronization.

### Thread and synchronization model
- Thread states include Created, Runnable, Running, Waiting, and Terminated.
- Scheduling uses lower-number-is-higher priority with FIFO order among ties and core-affinity filtering.
- Sleep and synchronization timeouts use a monotonic nanosecond clock.
- Mutexes provide FIFO wait queues and direct owner hand-off.
- Manual-reset and auto-reset events are supported.
- WaitSynchronization validates the supplied handle array, waits on supported event/thread objects, returns the first signaled index, and supports timeout and cancellation.
- CancelSynchronization interrupts a blocked wait or marks the target thread so its next synchronization call returns an interrupted result. Event wait queues are cleaned up on completion, timeout, and cancellation.

## Explicit compatibility gaps

- **MapMemory/UnmapMemory:** not implemented. Correct support needs shared physical-page backing, alias tracking, and consistent source/destination permission and attribute transitions; copying bytes is not equivalent.
- **SetHeapSize:** currently tracks a bounded synthetic heap at a fixed base. It does not reproduce Horizon's ASLR-selected heap region, physical-page allocation, process resource-limit accounting, or memory-block state transitions.
- **SetMemoryPermission/SetMemoryAttribute:** the current model validates a restricted subset of permission/attribute values. Horizon memory-block flags such as CanReprotect, Locked, and Uncached interaction are not fully represented.
- **QueryMemory:** writes a 0x28-byte MemoryInfo-compatible layout, but PageInfo is currently returned as zero and IPC/device reference counts are not modeled. The complete Horizon memory-region map and exact region splitting/coalescing rules remain unfinished.
- **Synchronization SVCs:** arbitration and process-wide-key syscalls (0x1A-0x1D) are not implemented. The existing mutex primitive is not yet wired to those syscall ABIs.
- **Kernel ABI:** the full Horizon Result-code mapping, handle ownership/rights table, wait-all semantics, timeout edge cases, complete thread context switching, and multi-core preemption remain unfinished.
- **Horizon HLE services:** HIPC/CMIF and services such as sm, fssrv, nvdrv, nvnflinger, hid, audren, and hwopus are architecture targets, not implemented services yet.

## Execution order

Build the CPU interpreter and guest memory model before adding JIT. Build command decoding and shader IR tests before Vulkan execution. Keep every subsystem independently testable.
