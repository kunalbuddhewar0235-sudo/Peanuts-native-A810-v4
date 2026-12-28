# Architecture

## Layering

1. `common`: shared IDs, errors, logging abstractions, and checked arithmetic.
2. `memory`: guest address spaces, page tables, permissions, shared/transfer memory.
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
- A fallibly allocated two-level page directory avoids allocating a flat 4 GiB backing buffer.
- Guest ranges are checked for overflow and bounds before access. Missing pages read as zero.
- A write validates its full range and allocates all missing data pages before modifying guest bytes.

### AArch64 interpreter subset
- Architectural state includes x0-x30, SP, PC, and NZCV.
- Implemented instructions: NOP, MOVZ, ADD/SUB immediate (with flags), B/BL, CBZ/CBNZ, BR/BLR/RET, and unsigned-offset 32-/64-bit LDR/STR.
- Unsupported encodings return explicit errors. This subset is a bring-up foundation, not complete ARMv8-A coverage.

## Implemented Horizon kernel foundation

- SVC instruction traps are returned as a distinct CPU step outcome, preserving the syscall immediate and instruction address.
- The kernel dispatcher currently handles SVC 0x08-0x0D and 0x10: CreateThread, StartThread, ExitThread, SleepThread, GetThreadPriority, SetThreadPriority and GetCurrentProcessorNumber.
- Thread states include Created, Runnable, Running, Waiting and Terminated. Scheduling uses lower-number-is-higher priority with FIFO order among ties, and core-affinity filtering.
- Sleep deadlines use a monotonic nanosecond clock; advancing time wakes expired sleepers.
- Synchronization building blocks include FIFO mutex hand-off and manual/auto-reset events with fallible waiter-queue growth.
- This is not yet a complete Horizon ABI: memory-management, IPC, handle-table, wait-synchronization, arbitration, exact Result-code mapping and multi-core preemption are not implemented.

## Execution order

Build the CPU interpreter and guest memory model before adding JIT. Build command decoding and shader IR tests before Vulkan execution. Keep every subsystem independently testable.
