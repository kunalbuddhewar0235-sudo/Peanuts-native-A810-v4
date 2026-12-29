# Switch 1 Emulator (Rust)

A clean Rust-first Nintendo Switch 1 emulator research and implementation workspace.

## Language policy
- Rust 1.101.0 is the sole implementation language for CPU, Horizon OS HLE, memory, GPU, shaders, audio, frontend, and tools.
- Do not add C, C++, C#, Kotlin, Java, JNI, CMake, or non-Rust application source trees or build dependencies.

## Project status
The workspace has executable guest-memory, AArch64 interpreter, and early Horizon kernel foundations. It is not yet a bootable, complete, or game-compatible emulator. No Android APK or physical-device validation is currently provided.

## Implemented foundation

### Guest memory
- Sparse guest address space capped at 4 GiB, using lazily backed 4 KiB pages and fallible host allocations.
- Checked guest range arithmetic and all-or-nothing allocation of missing pages before a write is applied.
- Per-page read, write, and execute permissions; instruction fetch checks execute permission.
- Modeled Uncached and PermissionLocked attributes, and a contiguous region query over matching page metadata.
- Shared physical-frame backing: MapMemory/UnmapMemory creates coherent virtual aliases without copying page contents; partial unmapping is supported.
- Handle-backed SharedMemory objects can be mapped into separate guest address spaces with shared physical-page coherence and separate creator/remote permission masks. Backing bytes remain sparse until first write; mappings hold object references until unmap/address-space teardown.
- CreateTransferMemory (0x15) requires source pages with the Horizon `CanTransfer` state flag, retains existing physical pages, reprotects the source range to the requested non-executable permission, and sets the borrowed-memory attribute. MapTransferMemory/UnmapTransferMemory (0x51/0x52) map the same backing into another address space with the exact creation size and permissions. CloseHandle (0x16) restores original source permissions and clears the attribute after all mappings are removed.
- Little-endian byte, halfword, word, and doubleword access.

### AArch64 interpreter
- Architectural x0-x30, SP, PC, and NZCV state.
- Current instruction subset: NOP; MOVN/MOVZ/MOVK; ADD/SUB immediate and shifted-register; logical shifted-register; ADR/ADRP; B/BL, B.cond, CBZ/CBNZ; BR/BLR/RET; unsigned-offset byte/halfword/word/doubleword loads and stores; SVC trap reporting.
- Unsupported encodings return explicit errors. This is a bring-up subset, not full ARMv8-A coverage.

### Horizon kernel foundation
Implemented SVC dispatch currently includes:
- Process/memory: SetHeapSize (0x01), SetMemoryPermission (0x02), SetMemoryAttribute (0x03), MapMemory (0x04), UnmapMemory (0x05), QueryMemory (0x06), ExitProcess (0x07).
- Memory objects: MapSharedMemory (0x13), UnmapSharedMemory (0x14), CreateTransferMemory (0x15), CloseHandle (0x16), CreateSharedMemory (0x50), MapTransferMemory (0x51), UnmapTransferMemory (0x52). CreateSharedMemory and CreateTransferMemory return handles in W1.
- Threads: CreateThread (0x08), StartThread (0x09), ExitThread (0x0A), SleepThread (0x0B), GetThreadPriority (0x0C), SetThreadPriority (0x0D), GetThreadCoreMask (0x0E), SetThreadCoreMask (0x0F), GetCurrentProcessorNumber (0x10).
- Events/synchronization: SignalEvent (0x11), ClearEvent (0x12), ResetSignal (0x17), WaitSynchronization (0x18), CancelSynchronization (0x19), ArbitrateLock (0x1A), ArbitrateUnlock (0x1B), WaitProcessWideKeyAtomic (0x1C), SignalProcessWideKey (0x1D).
- Priority/FIFO runnable-thread scheduling with core-affinity filtering, monotonic sleep deadlines, thread lifecycle states, manual/auto-reset events, FIFO/priority mutex hand-off, address-arbitration wait queues, process-wide condition-key wait queues, mutex reacquisition on signal/timeout, and event cancellation.

## Known limitations

- NPDM support is structural only: ACID bytes are range-checked but not signature-verified, ACI0 permissions are not reconciled against ACID, and no executable/NSO/NRO segment loader or firmware-specific ASLR allocator is integrated. Resource charges are based on loader-supplied ASLR-selected regions, not discovered automatically.

- This is not a complete Horizon ABI. `CreateSession` paired handle creation and `CloseHandle` lifetime accounting are modeled, but session-manager connections, HIPC/CMIF message transport, process-specific thread/event handles, automatic IPC handle delivery, full context switching, multi-core preemption, and many other kernel calls are not implemented.
- MapMemory/UnmapMemory model page-aligned shared-frame aliases, exact source/destination pairs, `CanAlias` source-state validation, source reprotection, partial unmapping, and the modern Stack (`0x5C3C0B`) or legacy Alias (`0x00482907`) destination state. Destinations are constrained to loader-supplied `GuestMemoryLayout.stack_region` or `alias_region` bounds when present; the loader must still supply firmware-appropriate ASLR ranges.
- Memory-object handles are stored in process-local tables. SharedMemory objects record their owner, creator/remote permission masks, duplicated process-local handles, mapping ownership, reference counts, and receiver mapped-memory quota. TransferMemory handles can be duplicated between processes; the owner must retain its handle until all remote mappings and duplicated handles are released. `CloseHandle` is rejected while the calling process still has a mapping that requires that handle.
- Per-process heap base/size, memory limits, shared-object ownership accounting, remote mapping quotas, explicit process-scoped SVC dispatch, and guarded process destruction are modeled. `duplicate_memory_handle` is the kernel-side handle-transfer primitive; HIPC/CMIF does not yet deliver handles automatically.
- SharedMemory objects allocate a sparse page-reference table and commit page contents lazily on first write. Process quotas now account shared-memory ownership, remote shared/transfer mappings, heap reservations, static code, stacks, TLS, IPC buffers, GPU address-space reservations, and NPDM system-resource heap charges. These are logical reservation counters, not a complete physical-page allocator.
- Horizon ResourceLimit objects implement CreateResourceLimit, SetResourceLimitLimitValue, GetResourceLimitLimitValue, GetResourceLimitCurrentValue, and GetResourceLimitPeakValue. Process attachments aggregate PhysicalMemoryMax, ThreadCountMax, EventCountMax, TransferMemoryCountMax, and SessionCountMax; current/peak values are updated as supported resources are created and released. CreateSession creates paired endpoints and retains the session charge until both handles close. ConnectToPort/ConnectToNamedPort, service-manager sessions, automatic handle transfer, IPC message counts, and complete Horizon resource-limit defaults/inheritance remain unimplemented.
- The kernel maintains separate Application, Applet, and System pool ledgers under a fixed 4 GiB profile. Defaults reserve 40 MiB for Applet and about 43.9 MiB for System: a page-aligned runtime baseline of about 11.9 MiB plus a 32 MiB uncommitted base-heap budget for mods and asset redirection. Application receives the remainder. Pool limits are configurable but their combined ceiling cannot exceed 4 GiB. Temporary work may reallocate up to 10 MiB of Application capacity to Applet or System; Application's effective limit drops by the same amount, and the loan cannot be returned until the receiving pool is back within its base ceiling. Processes select their pool explicitly; the default process pool is Application.
- The loader parses the NPDM META/ACI0 structure, validates descriptor and child-section bounds, and builds a process layout from explicit ASLR-selected ranges. It charges static code, main stack, TLS, IPC, GPU reservations, and the NPDM system-resource heap when the kernel creates the process.
- ArbitrateLock/ArbitrateUnlock use the W0 wait-tag, X1 tag-location, W2 self-tag convention. WaitProcessWideKeyAtomic uses X0 key address, X1 mutex/tag address, W2 self-tag, and X3 timeout. The model queues by key address and reacquires the mutex before returning after a signal or timeout.
- SetHeapSize requires a loader-supplied `GuestMemoryLayout.heap_region`; it reserves/releases the modern Heap state and charges both the process aggregate limit and its assigned global pool. It no longer invents a synthetic heap address. The loader still receives ASLR-selected regions from an external address-space allocator; this workspace does not yet generate those addresses, authenticate the signed ACID descriptor, or load executable segments.
- SetMemoryPermission and SetMemoryAttribute enforce the modeled CanReprotect and CanChangeAttribute state flags, with a restricted permission/attribute subset. IPC/device references, GPU-sharing attributes, and complete memory-block transitions remain incomplete.
- QueryMemory returns the 0x28-byte MemoryInfo layout with MemoryType encoded as the low byte of MemoryState. PageInfo output is currently zero; IPC/device reference counts, physical page flags, and a complete Horizon region map are not modeled.
- Thread scheduling is a deterministic single-core model. It does not yet save/restore full guest CPU contexts across real multi-core execution or implement Horizon's preemption model.
- Process-wide-key timeouts must be advanced through `Kernel::advance_time_with_memory` so the guest mutex can be reacquired; the plain timer API cannot complete those waits.
- CancelSynchronization currently covers WaitSynchronization waits; it does not yet cancel mutex-arbitration or process-wide-key waits.

## Architecture
- **CPU:** ARMv8-A/AArch64 interpreter first; a host JIT is a later milestone.
- **Kernel:** SVC dispatch, thread scheduling, synchronization, and future HIPC/CMIF and HLE service registry.
- **Memory:** bounded sparse guest address spaces, page permissions and attributes, shared-frame aliases, handle-backed shared-memory objects, and transfer-memory frame retention.
- **GPU:** Tegra X1 / Maxwell GPFIFO, DMA, engine registers, and shader decoding through typed SSA IR to SPIR-V for Vulkan.
- **Loading and crypto:** NRO, NSO, NCA, NSP, and XCI parsing; AES-128 CTR/XTS using keys supplied by the user from their own console.
- **Frontend/audio:** Rust UI and input, Vulkan presentation, audio backend and Opus decoding.

## Build prerequisites
- Rust toolchain 1.101.0 (or a compatible newer stable toolchain when explicitly adopted)
- Vulkan SDK / loader and SPIR-V tools for graphics development
- Platform-appropriate Rust windowing, input, and audio dependencies

## Development sequence
1. Keep the workspace, error types, and deterministic tests healthy.
2. Expand CPU coverage and complete architectural exception/context support.
3. Complete Horizon memory-map, shared memory, transfer memory, and synchronization semantics.
4. Implement HIPC/CMIF and core Horizon services.
5. Implement filesystem and content-container parsing.
6. Build Maxwell command decoding and shader translation incrementally.
7. Integrate Vulkan resource management and presentation, then audio/frontend integration.
8. Validate on host and Android ARM64 with reproducible CI and physical-device tests.

## Legal and security notes
Use only firmware, keys, and game data that you are legally entitled to use. Never commit console keys, firmware dumps, copyrighted game content, decrypted executables, or personal secrets. See [SECURITY.md](SECURITY.md).

## License
No license has been selected yet. All rights reserved by default until a license is added.
