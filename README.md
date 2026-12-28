# Switch 1 Emulator (Rust)

A clean Rust-first Nintendo Switch 1 emulator research and implementation workspace.

## Language policy
- Rust is the implementation language for CPU, Horizon OS HLE, memory, GPU, shaders, audio, frontend, and tools.
- C#/.NET 8+ is an explicitly permitted alternative for a separately approved implementation.
- C++ and Kotlin are prohibited. Do not add C++, Kotlin, Java, JNI, or CMake dependencies.

## Project status
The repository now contains the first executable CPU and guest-memory foundations. It is still an early emulator implementation, not a complete or game-compatible emulator.

### Implemented foundation
- Sparse guest memory with a hard 4 GiB address-space limit, 4 KiB pages, lazy backing, explicit allocation errors, and checked range access.
- Initial AArch64 interpreter with instruction fetch, register/SP state, NZCV flags, MOVZ, ADD/SUB immediate, B/BL, CBZ/CBNZ, BR/BLR/RET, and 32-/64-bit unsigned-offset LDR/STR.
- Unit tests cover sparse memory, page-boundary access, bounds rejection, arithmetic, branches, loads/stores, unsupported instructions, and misaligned PC handling.
- The CPU instruction subset is intentionally incomplete; unsupported encodings return an error rather than being treated as no-ops.

## Architecture
- **CPU:** ARMv8-A/AArch64 interpreter first; initial support includes MOVN/MOVZ/MOVK, logical shifted-register operations, conditional/unconditional branches, loads/stores and SVC trap reporting. Later AArch64 host JIT using Cranelift or a custom IR where supported.
- **Kernel:** Initial SVC dispatch for thread lifecycle, sleep/yield and priority; priority/FIFO thread scheduler, timer wakeups, mutex hand-off and manual/auto-reset event primitives.
- **Horizon HLE:** SVC dispatch, threads, synchronization, HIPC/CMIF, and services including sm, fssrv, nvdrv, nvnflinger, hid, audren, and hwopus.
- **GPU:** Tegra X1 / Maxwell GPFIFO, DMA, engine registers, and shader decoding through typed SSA IR to SPIR-V for Vulkan.
- **Memory:** guest virtual address spaces, page tables, R/W/X permissions, shared memory, and transfer memory.
- **Loading and crypto:** NRO, NSO, NCA, NSP, and XCI parsing; AES-128 CTR/XTS using keys supplied by the user from their own console.
- **Frontend/audio:** Rust UI and input, Vulkan presentation, audio backend and Opus decoding.

## Workspace plan
The workspace will be split into focused crates:
1. cpu
2. kernel
3. memory
4. gpu
5. loader
6. crypto
7. audio
8. frontend
9. common
10. test-support

## Build prerequisites
- Rust toolchain 1.101.0 (or a compatible newer stable toolchain when explicitly adopted)
- Vulkan SDK / loader and SPIR-V tools for graphics development
- Platform-appropriate Rust windowing, input, and audio dependencies

## Development sequence
1. Establish workspace, error types, logging, and deterministic tests.
2. Implement guest memory and CPU interpreter foundations.
3. Build SVC, thread scheduling and synchronization foundations.
3. Add SVC, scheduler, synchronization, and IPC primitives.
4. Implement filesystem and content-container parsing.
5. Build Maxwell command decoding and shader translation incrementally.
6. Integrate Vulkan resource management and presentation.
7. Add audio and frontend integration.
8. Validate on host and Android ARM64 with reproducible CI.

## Legal and security notes
Use only firmware, keys, and game data that you are legally entitled to use. Never commit console keys, firmware dumps, copyrighted game content, decrypted executables, or personal secrets. See [SECURITY.md](SECURITY.md).

## License
No license has been selected yet. All rights reserved by default until a license is added.
