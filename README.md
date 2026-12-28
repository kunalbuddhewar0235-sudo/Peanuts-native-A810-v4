# Switch 1 Emulator (Rust)

A clean Rust-first Nintendo Switch 1 emulator research and implementation workspace.

## Language policy
- Rust is the implementation language for CPU, Horizon OS HLE, memory, GPU, shaders, audio, frontend, and tools.
- C#/.NET 8+ is an explicitly permitted alternative for a separately approved implementation.
- C++ and Kotlin are prohibited. Do not add C++, Kotlin, Java, JNI, or CMake dependencies.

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
- CreateTransferMemory (0x15) retains existing physical pages, reprotects the source range to the requested non-executable permission, and sets the borrowed-memory attribute. MapTransferMemory/UnmapTransferMemory (0x51/0x52) map the same backing into another address space with the exact creation size and permissions. CloseHandle (0x16) restores original source permissions and clears the attribute after all mappings are removed.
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

- This is not a complete Horizon ABI. HIPC/CMIF, service-manager sessions, the process/handle table, full context switching, multi-core preemption, and many other kernel calls are not implemented.
- MapMemory/UnmapMemory currently model page-aligned shared-frame aliases with matching source/destination pairs and partial unmapping. The source is made inaccessible while borrowed and its original permissions are restored on unmap. This is not yet a complete Horizon address-space manager: the 2.0.0+ stack-region address bounds and region-state transitions are not enforced, and older firmware-specific Alias Region behavior is not modeled.
- SharedMemory creation, handle registration, creator/remote-rights checks, mapping/unmapping, mapping reference counts, and address-space teardown release are implemented. TransferMemory creation retains physical frames, reprotects its source pages, and restores the previous permissions/attribute when its handle is closed. MapTransferMemory/UnmapTransferMemory (0x51/0x52), transfer-memory mapping state, cross-process handle delivery, and process-specific handle tables remain unimplemented.
- SharedMemory objects currently allocate a sparse page-reference table for the object and commit page contents lazily on first write. The model does not yet enforce process resource limits or the full Horizon memory-state transition matrix.
- ArbitrateLock/ArbitrateUnlock use the W0 wait-tag, X1 tag-location, W2 self-tag convention. WaitProcessWideKeyAtomic uses X0 key address, X1 mutex/tag address, W2 self-tag, and X3 timeout. The model queues by key address and reacquires the mutex before returning after a signal or timeout.
- SetHeapSize currently tracks a bounded synthetic heap at a fixed base. It does not yet reproduce Horizon's ASLR-selected heap region, physical allocation, resource-limit accounting, or full memory-state transitions.
- SetMemoryPermission and SetMemoryAttribute validate a restricted subset of flags. Memory-block state such as CanReprotect, Locked, and Uncached interaction is not fully represented.
- QueryMemory returns a 0x28-byte MemoryInfo-compatible layout, but page-state output, IPC/device reference counts, and the complete Horizon memory map are not modeled. Some non-heap regions are represented as free in this early model.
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
