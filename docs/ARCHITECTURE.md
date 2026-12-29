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
- `GuestMemoryLayout` accepts loader-provided heap, stack, and legacy alias bounds. `MapMemory` enforces supplied destination bounds and the source `CanAlias` flag; modern mappings enter Stack state (`0x5C3C0B`) and legacy mappings enter Alias state (`0x00482907`). `CreateTransferMemory` requires the source `CanTransfer` flag. Shared and transfer mappings use explicit destination state transitions. MemoryState tracks Free, Heap, Shared, Stack, Alias, TransferMemoryIsolated, and SharedTransferMemory plus CanReprotect, CanChangeAttribute, CanAlias, and CanTransfer bits.
- `reserve_memory_state`, `resize_memory_state`, and `release_memory_state` validate whole ranges before changing state. Heap resize is process scoped and charged to the process quota.
- `query_region` coalesces contiguous metadata only when permissions, attributes, mapping role, and full MemoryState match; it is not a full Horizon memory-block map.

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
- Memory objects: 0x13 MapSharedMemory, 0x14 UnmapSharedMemory, 0x15 CreateTransferMemory, 0x16 CloseHandle, 0x50 CreateSharedMemory, 0x51 MapTransferMemory, 0x52 UnmapTransferMemory. CreateSharedMemory and CreateTransferMemory return new handles in W1. Memory-object handles are process local; `duplicate_memory_handle` creates receiver-local handles and increments object references.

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

- **NPDM loader boundary:** META and ACI0 parsing validates fixed-header fields, descriptor file bounds, ACI0 alignment, and FAC/SAC/KAC subsection bounds. The process-layout builder validates explicit ASLR-selected regions and derives initial resource charges. It does not select ASLR addresses, authenticate ACID signatures, reconcile ACI0 permissions against ACID, or load NSO/NRO executable segments.

- **MapMemory/UnmapMemory:** shared-frame aliasing, source protection, exact-pair validation, partial unmapping, CanAlias source checks, modern Stack state, and legacy Alias state are implemented. Destination bounds are enforced when the loader supplies `GuestMemoryLayout.stack_region` or `alias_region`. Automatic ASLR region discovery and firmware-version selection remain loader responsibilities.
- **SetHeapSize:** process-local heap base/size comes only from supplied `GuestMemoryLayout.heap_region`; calls fail with invalid-memory-state when the loader has not provided a heap range. Heap-state resize, aggregate process quota charging, and Application/Applet/System pool charging and release are implemented. ASLR selection itself remains an external loader input.
- **SetMemoryPermission/SetMemoryAttribute:** CanReprotect and CanChangeAttribute are enforced using MemoryState flags, but only a subset of permission/attribute values is supported. IPC/device/GPU reference transitions and all Horizon memory-block state combinations remain incomplete.
- **QueryMemory:** writes the 0x28-byte MemoryInfo layout with MemoryType as the low 8 bits of MemoryState. PageInfo is zero because physical page/PTE flags are not yet modeled. IPC/device reference counts and the complete Horizon memory-region map remain unfinished.
- **Shared/transfer memory:** SharedMemory and TransferMemory objects have process owners, process-local handle tables, explicit duplicate-handle transfer, object references, process-local mapping records, creator/remote permissions, and mapping lifetime checks. Receiver mappings are charged against per-process mapped-memory quotas; shared ownership and heap bytes are also accounted. HIPC copy/move handle descriptors now transfer these memory-object handles between the client and server process tables; the receiver receives a distinct handle value, copy preserves the sender handle, and move closes the sender handle after duplication. Other kernel-object handle classes are not yet transferable through IPC.
- **Memory resource accounting:** process quotas account shared-object ownership, remote shared/transfer mappings, heap reservations, static code, main stacks, TLS, IPC buffers, GPU address-space reservations, and NPDM system-resource heaps. Independent per-process category ceilings are enforced for static code, stack, TLS, IPC, and GPU reservations. Global pool ledgers enforce the fixed 4 GiB Application/Applet/System split (40 MiB Applet, about 43.9 MiB System, remainder Application by default). The System pool begins with an approximately 11.9 MiB runtime reservation and leaves 32 MiB of initial capacity for its bounded mod/asset heap. A checked temporary-borrow ledger can shift up to 10 MiB from Application capacity to Applet or System and refuses to return borrowed capacity while it remains in use. Horizon ResourceLimit objects implement configured/current/peak values and aggregate PhysicalMemoryMax, ThreadCountMax, EventCountMax, TransferMemoryCountMax, and SessionCountMax accounting for the modeled process, thread, event, transfer-memory and CreateSession lifecycles. These are logical reservations; physical-page pools, per-process endpoint accounting for cross-process sessions, HIPC/CMIF IPC resource counts, and device reference accounting remain incomplete.
- **Synchronization SVCs:** the 0x1A-0x1D subset is implemented as a deterministic single-core model. Full tag validation, contention/race behavior under multi-core scheduling, cancellation of arbitration/CV waits, exact timeout edge cases, and process-wide-key reference counting are not yet modeled.
- **Kernel ABI:** memory-object handle rights and process-local memory ownership are modeled, but thread/event handles remain global, rights are not yet assigned through service-specific policies, and full Horizon Result-code mapping, wait-all semantics, complete thread context switching, and multi-core preemption remain unfinished. ResourceLimit SVCs, paired CreateSession/CloseHandle endpoint lifetimes, named/local port creation and connection, AcceptSession, SendSyncRequest, and ReplyAndReceive are implemented as a bounded single-core IPC path. This does not constitute full Horizon kernel ABI coverage.
- **Horizon HLE services:** the IPC transport provides the substrate for service objects, but service implementations such as fssrv, nvdrv, nvnflinger, hid, audren, and hwopus remain unimplemented.

## Execution order

Build the CPU interpreter and guest memory model before adding JIT. Build command decoding and shader IR tests before Vulkan execution. Keep every subsystem independently testable.


## HIPC/CMIF transport status

The kernel's `crates/kernel/src/ipc.rs` module validates bounded HIPC message headers and raw-data ranges against the 0x100-byte TLS MessageBuffer. It parses the special-header process ID and copy/move handle arrays, retains handle-field offsets for safe translation, and validates CMIF SFCI request headers. The kernel has a process-scoped port/session path for local client-port connections and named-port connections, including AcceptSession and endpoint close handling.

`SendSyncRequest` reads the caller's TLS message, validates SFCI, queues it against the client session, and blocks the client thread. `ReplyAndReceive` delivers queued requests to the server TLS buffer, records the selected handle index, and routes a validated SFCO reply back to the waiting client. Waiting server threads are made runnable when a new connection or request arrives; timed waits complete with the modeled timeout result.

HIPC copy/move descriptors transfer only process-scoped SharedMemory and TransferMemory handles. The receiver gets process-local handle values; move descriptors close the source handle after the receiver-side duplicate is established. Unsupported handle classes are rejected.

Send, Receive, and Exchange MapData descriptors are decoded and validated. The sender range must be within its guest address space, carry the matching Horizon IPC-send state flag, grant the required source read/write access, and have neither the borrowed nor uncached memory attribute. The server's IPC resource budget is charged before input data is snapshotted. Temporary server-side IPC-state ranges are reserved with rollback metadata preallocated; the HIPC address fields are rewritten to those ranges. Send data is copied client-to-server, Receive data is copied server-to-client on reply, and Exchange data is copied in both directions. The service-side mapping is removed and its process IPC charge released after output collection and before the client is resumed. This is a bounded copy-backed address-space bridge, not yet a shared physical-frame alias implementation. A reply carrying map descriptors is rejected, consistent with HIPC's reply restrictions.

Pointer descriptors and ReceiveList buffers are parsed but remain unsupported by the kernel transport; the dispatcher rejects requests using them rather than silently dropping data. Full domain-object command dispatch and domain response framing, asynchronous IPC, session cancellation, service-manager policy, complete handle-type coverage, and the full Horizon result-code table remain outstanding. The tests exercise HIPC parsing and descriptor rewriting, malformed-message rejection, named-port SVC pointer outputs, cross-process connect/accept, SFCI/SFCO request/reply, copy/move handle semantics, and an end-to-end Send/Receive/Exchange buffer round trip with cleanup.
