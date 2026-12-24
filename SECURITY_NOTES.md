**English** · [简体中文](./SECURITY_NOTES.zh-CN.md)

# ACFramework Low-Level Internals & Offensive/Defensive Security Notes

This document captures the Windows kernel mechanisms, security boundaries, and offensive/defensive engineering takeaways learned while building `ACFramework` (an open-source, standard WDM/WDK communication foundation). It serves as an ongoing reference and security audit checklist.

---

## 01. Device Access Control, Buffering Modes & LPE vs. BYOVD Boundaries

Source references: `driver/Driver.cpp`, `shared/Protocol.h`

### 1.1 Hardening Device Creation with `IoCreateDeviceSecure` & SDDL

- **Mechanism**: Named devices created via legacy `IoCreateDevice` without an explicit security descriptor typically inherit permissive default DACLs that allow unprivileged users (e.g., `Authenticated Users`) to open handles. Calling `IoCreateDeviceSecure` (linking `wdmsec.lib`) atomically applies a strict DACL at creation time.
- **Current SDDL Breakdown**: `D:P(A;;GA;;;SY)(A;;GA;;;BA)`
  - `D:` — DACL (Discretionary Access Control List)
  - `P` — Protected (blocks inheritance of more permissive ACEs from parent containers)
  - `(A;;GA;;;SY)` — Allow + Generic All (`GA`) for Local System (`SY`)
  - `(A;;GA;;;BA)` — Allow + Generic All (`GA`) for Built-in Administrators (`BA`)

### 1.2 `FILE_DEVICE_SECURE_OPEN` & Device Namespace Subpath Bypass

- **Vulnerability (Offensive View)**:
  - When user mode calls `CreateFileW(L"\\\\.\\JakeIO", ...)`, the I/O Manager checks the DACL on `\Device\JakeIO` and denies non-admin callers (`STATUS_ACCESS_DENIED`).
  - If `FILE_DEVICE_SECURE_OPEN` (`0x00000100` in `Characteristics`) is **omitted**, an unprivileged caller can append an arbitrary subpath such as `CreateFileW(L"\\\\.\\JakeIO\\anything", ...)`.
  - Seeing the remaining path `\anything`, the Object Manager treats it as a device-internal namespace open and **skips the device object's DACL check**, delegating authorization to the driver's `IRP_MJ_CREATE` handler. If `OnOpen` blindly returns `STATUS_SUCCESS` without inspecting `FileObject->FileName` or caller identity, the low-privileged process obtains a valid handle and can invoke any IOCTL.
- **Defense (Blue-Team View)**: Always pass `FILE_DEVICE_SECURE_OPEN` when creating named devices so the I/O Manager uniformly enforces the device DACL on both root opens and relative subpath opens.

### 1.3 Key Distinction: LPE vs. BYOVD

| Dimension | LPE (Local Privilege Escalation) | BYOVD (Bring Your Own Vulnerable Driver) |
| --- | --- | --- |
| Attacker initial privilege | Standard unprivileged user (cannot load drivers) | Administrator (`SeLoadDriverPrivilege`, can install and load legitimately signed drivers) |
| Goal | Escalate to `SYSTEM` or breach kernel boundary | Abuse a legitimately signed driver to enter Ring 0, bypass DSE, terminate PPL-protected EDRs, or access protected memory |
| Role of device ACL | **Effective barrier**: `SY/BA` + `FILE_DEVICE_SECURE_OPEN` blocks standard users directly | **Insufficient alone**: The attacker is already in `BA` and can open admin-only devices |

- **Three Hard Rules to Prevent a Defensive Driver from Becoming a BYOVD Target**:
  1. **Minimize exposed capabilities (Most critical)**: Never expose generic arbitrary physical/virtual memory read/write, arbitrary PID termination, or arbitrary MSR/IO port access over IOCTL. Keep defensive logic self-contained in kernel mode and only return structured telemetry/status.
  2. **Strong caller authentication**: Do not rely on SDDL alone. In `IRP_MJ_CREATE`, further validate caller identity (trusted service binary path, code signature, exclusive session or handshake) to reject untrusted administrative processes.
  3. **Pre-release security audit checklist**:
     - **Dynamic (WinDbg)**: Run `!devobj \Device\<DeviceName>` and verify both `SecurityDescriptor` and `Characteristics` (`0x00000100` / `FILE_DEVICE_SECURE_OPEN`).
     - **Static (disassembly/review)**: Verify imports use `IoCreateDeviceSecure` (or equivalent `ObSetSecurityObjectByPointer`), inspect `IRP_MJ_CREATE` for caller checks, and audit every `IRP_MJ_DEVICE_CONTROL` case for dangerous primitives.

### 1.4 Scope Separation: `DO_BUFFERED_IO` vs. `METHOD_BUFFERED`

- **`device->Flags |= DO_BUFFERED_IO`**: Governs **only `IRP_MJ_READ` and `IRP_MJ_WRITE`** (`ReadFile` / `WriteFile`).
- **`CTL_CODE(..., METHOD_BUFFERED, ...)`**: Encoded in the lowest 2 bits of each IOCTL code; governs **only `IRP_MJ_DEVICE_CONTROL`** (`DeviceIoControl`) independently per command.
- **Fallback Pitfall**: Neither replaces the other. Removing `DO_BUFFERED_IO` leaves `DeviceIoControl` intact, but causes `ReadFile / WriteFile` to fall back to **Neither I/O**, leaving `irp->AssociatedIrp.SystemBuffer == NULL` (raw user address in `irp->UserBuffer`). Dereferencing `SystemBuffer` in `OnRead / OnWrite` immediately triggers a `0x50 PAGE_FAULT_IN_NONPAGED_AREA` BSOD.

---

## 02. `METHOD_BUFFERED` Buffer Reuse, Length Checks & `IoStatus.Information` Pitfalls

Source references: `driver/IoRequest.h`, `driver/NormalRequests.cpp`, `driver/CustomRequests.cpp`

### 2.1 Single Shared `SystemBuffer` for Input and Output

- **Mechanism**: Under `METHOD_BUFFERED`, the I/O Manager allocates a **single** NonPagedPool buffer of size `max(InputBufferLength, OutputBufferLength)`. User input is copied in before dispatch, and the first `IoStatus.Information` bytes of that same buffer are copied back to user mode upon completion.
- **Why `ReadInput` copies to a local stack struct**: Casting `Buffer()` directly and writing output fields while still reading input fields overwrites unread input data in place.
- **Defensive Carryover (Double Fetch / TOCTOU)**: Although `METHOD_BUFFERED` itself prevents user-mode concurrent modification, keeping the discipline of "validate length -> copy once into local kernel struct -> operate solely on local copy" directly protects against **Double Fetch (TOCTOU)** vulnerabilities if high-throughput shared memory or `METHOD_NEITHER` channels are introduced later.

### 2.2 Input `!=` vs. Output `<` Semantics & Zero-Length `NULL` Buffers

- **Exact input match (`InputBufferLength != sizeof(T)`)**: Enforces a strict protocol contract; too small causes kernel pool over-read, while too large signals a mismatched struct or client version.
- **Minimum output size (`OutputBufferLength < sizeof(T)`)**: Callers may supply a larger reusable output buffer; writing `sizeof(T)` bytes and setting `Information = sizeof(T)` is safe. Writing when `< sizeof(T)` causes a **NonPagedPool buffer overflow**, corrupting adjacent `_POOL_HEADER` metadata (BSOD or exploitable kernel arbitrary write).
- **Zero-length `SystemBuffer == NULL`**: When `ReadFile / WriteFile` length is 0 (or both IOCTL lengths are 0), the I/O Manager does not allocate a `SystemBuffer` (`NULL`). `OnWrite / OnRead` therefore guard `RtlCopyMemory` with `if (length > 0)`.

### 2.3 Two Vulnerability Classes Caused by Incorrect `IoStatus.Information`

Upon `IoCompleteRequest`, `IopCompleteRequest` copies `IoStatus.Information` bytes from `SystemBuffer` back to `UserBuffer`, fills `lpBytesReturned`, and frees `SystemBuffer`.

1. **Uninitialized Kernel Pool Disclosure (Info Leak / KASLR Bypass)**:
   - `SystemBuffer` is allocated from kernel pool **without zeroing**, so unused bytes contain stale kernel pool data (potentially kernel pointers or pool metadata).
   - Failing to zero-initialize output structs (`= {}` / `RtlZeroMemory`) leaves **struct alignment padding bytes** uninitialized; leaving stale `Information` on error paths likewise copies dirty kernel memory back to user mode, enabling KASLR defeat.
2. **Out-of-Bounds Copy (`Information > OutputBufferLength`)**:
   - Setting `Information` larger than `OutputBufferLength` instructs `IopCompleteRequest` to read past `SystemBuffer` and write past user-mode `UserBuffer`, leaking adjacent kernel pool memory, crashing on unmapped pages, or corrupting user memory.
- **Rule**: Always zero-initialize output structs, update `m_bytesReturned` only after validated `WriteOutput`, and force `IoStatus.Information = 0` whenever `!NT_SUCCESS(status)`.

---

## 03. IRQL, Kernel Lock Selection & Concurrency Deadlock / BSOD Boundaries

Source references: `driver/DriverState.h`, `driver/CustomRequests.cpp`, `driver/NormalRequests.cpp`

### 3.1 Three Common Windows Kernel IRQL Levels

| IRQL | Value | Typical Execution Context | Blocking / Waiting | Paged Memory Access |
| --- | --- | --- | --- | --- |
| `PASSIVE_LEVEL` | 0 | `DriverEntry`, `OnUnload`, standard `IRP_MJ_*` dispatch routines | Allowed | Allowed |
| `APC_LEVEL` | 1 | While holding `FAST_MUTEX` or inside critical/guarded regions | Allowed | Allowed |
| `DISPATCH_LEVEL` | 2 | Thread dispatcher, DPCs, kernel timers, while holding `KSPIN_LOCK` | **Forbidden (BSOD)** | **Forbidden (`0x0A` BSOD)** |

- **Iron Rule**: At `DISPATCH_LEVEL`, thread scheduling on the current CPU core is suspended. Waiting/sleeping or faulting on paged memory/code immediately triggers `0x0A IRQL_NOT_LESS_OR_EQUAL` or `ATTEMPTED_SWITCH_FROM_DPC`.

### 3.2 Two Hard Constraints of `FAST_MUTEX`

1. **Non-recursive**: `ExAcquireFastMutex` raises IRQL to `APC_LEVEL` (preventing external suspend APCs from stalling lock holders), but does **not** support recursive acquisition by the same thread — re-entering deadlocks permanently. Hence `OnCommand` wraps `commandCount++` in an explicit inner scope `{ AutoLock lock(g_state.lock); ... }` so the lock releases before dispatching into `OnGetStatus` or `OnClearMessage`.
2. **Forbidden at `DISPATCH_LEVEL`**: `FAST_MUTEX` is a sleepable lock assuming caller `IRQL <= APC_LEVEL`. Never acquire it inside DPCs, kernel timers, or spinlock-protected paths.

### 3.3 Quick Lock Selection Guide

- **`PASSIVE_LEVEL` exclusive (low contention)**: `FAST_MUTEX`.
- **`PASSIVE_LEVEL` read-mostly** (e.g., protected process lists, trusted module tables): `EX_PUSH_LOCK` or `ERESOURCE` for concurrent readers.
- **`<= DISPATCH_LEVEL` shared state** (e.g., telemetry ring buffers, DPC paths): `KSPIN_LOCK` or `EX_SPIN_LOCK`, with all accessed data residing in **`NonPagedPoolNx`** and minimal hold duration.
- **Single 32/64-bit flags and counters** (e.g., `g_state.loggingEnabled`): `volatile LONG` + `Interlocked*` atomics (`lock`-prefixed instructions on x64). Avoiding `g_state.lock` for `loggingEnabled` prevents recursive deadlocks when `LOG(...)` is invoked inside locked regions (such as `OnWrite`, `OnRead`, and `OnClearMessage`) and stays safe at any IRQL.

---

## 04. Kernel C++ Runtime Limits, Unload Reference Counting & `CLEANUP` vs. `CLOSE`

Source references: `driver/DriverState.h`, `driver/Driver.cpp`, `app/WindowsError.h`

### 4.1 Why Global Constructors Don't Run in `.sys`, While Local RAII Does

- **User-mode `.exe`**: Starts at CRT entry (`mainCRTStartup` / `wmainCRTStartup`), which iterates `.CRT$XCA ~ .CRT$XCZ` to run global constructors before `main` and invokes `atexit` destructors on exit.
- **Kernel-mode `.sys`**: Enters `GsDriverEntry` (initializing only the `/GS` stack cookie) and jumps straight to `DriverEntry` **without walking global constructor tables** (nor calling global destructors on unload).
- **Convention**:
  - Keep global state (`DriverState g_state`) as trivial zero-initialized data (`.bss`), initializing non-zero fields (`ExInitializeFastMutex`, `loggingEnabled`) explicitly in `DriverEntry` and tearing down in `OnUnload`.
  - Stack-local RAII objects (`AutoLock`, `IoRequest`) do not depend on CRT — the compiler emits constructor/destructor calls directly at scope entry and exit, preventing leaked locks or uncompleted IRPs on early returns.

### 4.2 Deferred Unload & `IRP_MJ_CLEANUP` vs. `IRP_MJ_CLOSE`

- **Unload gating**: While any handle remains open, `DEVICE_OBJECT::ReferenceCount > 0`. Calling `ControlService(STOP)` + `DeleteService` marks the driver pending unload (`ERROR_SERVICE_MARKED_FOR_DELETE` on subsequent attempts) without running `OnUnload` until all handles and kernel references reach zero.
- **Exact Ordering (`CLEANUP` first, `CLOSE` second)**:

| IRP | Trigger Condition | Execution Context | Responsibility |
| --- | --- | --- | --- |
| `IRP_MJ_CLEANUP` | Last user-mode handle to the `FILE_OBJECT` closes (`HandleCount == 0`) | Synchronous, in the context of the thread closing the handle (or exiting process) | Cancel all pending asynchronous IRPs tied to that handle; tear down active session state |
| `IRP_MJ_CLOSE` | All kernel pointer references also reach zero (`PointerCount == 0`) | Arbitrary thread context (not necessarily the original client process) | Release final per-connection context memory (e.g., `FileObject->FsContext`) |

- **Evolution Pitfall**: Because Phase 1 completes every IRP synchronously, omitting `IRP_MJ_CLEANUP` still works. Once asynchronous pending IRPs (Inverted Call) are added, failing to cancel pending IRPs in `IRP_MJ_CLEANUP` keeps `PointerCount > 0` forever — `IRP_MJ_CLOSE` never fires, client termination hangs, and the driver cannot unload.

---

## 05. Cross-Bit (WoW64) Protocol Safety & `DeviceClassGuid` Override Trap

Source references: `shared/Protocol.h`, `driver/Driver.cpp`

### 5.1 Why `void*` and `size_t` Are Forbidden in Protocol Structs

- **WoW64 mismatch**: On 64-bit Windows, kernel drivers are always 64-bit, whereas many games and launchers run as 32-bit (WoW64) processes. Including pointer-sized fields (`void*`, `HANDLE`, `size_t`) causes 4-byte vs. 8-byte layout divergence, breaking length checks or misaligning fields.
- **Protocol rules**:
  1. Use strictly fixed-width integers (`UINT32`, `INT32`, `UINT64`, `INT64`); zero-extend user addresses/handles into `UINT64`.
  2. Enforce exact sizes with `static_assert(sizeof(T) == ...)`; fill any natural alignment gaps with explicit `UINT32 reserved` fields and zero-initialize structs before transfer to prevent padding leaks.
  3. Increment `kVersion` whenever the protocol changes and validate version compatibility during connection handshake.

### 5.2 `IoCreateDeviceSecure` `DeviceClassGuid` Registry Override Trap

- **Two-tier priority mechanism**: The SDDL parameter in `IoCreateDeviceSecure` is named `DefaultSDDLString`. At device creation, Windows resolves security in two steps using `DeviceClassGuid`:
  1. **Priority 1 (Registry Override)**: Checks `HKLM\SYSTEM\CurrentControlSet\Control\Class\<GUID>\Properties` for a persisted security descriptor. **If present, the registry descriptor overrides the SDDL passed in code.**
  2. **Priority 2 (Code Default)**: Applies the driver's `D:P(A;;GA;;;SY)(A;;GA;;;BA)` only when no override exists under that GUID.
- **Collision Risk**: Reusing a public template GUID (or passing an invalid all-zero `GUID_NULL`) risks colliding with another driver whose class registry entry grants permissive access (e.g., `Everyone`), silently weakening your device's ACL.
- **Convention**: This project ships with its own freshly generated GUID so clones compile and run out of the box. Downstream derivative projects must generate a fresh unique GUID (`[guid]::NewGuid()`) before deployment and never use all zeros.

---

## 06. Three-Tier Privilege-Isolated Anti-Cheat Architecture

Evolution path: Hardened SDDL (`driver/Driver.cpp`) -> Reusable Anti-Cheat communication model

### 6.1 Resolving the Privilege Gap

Game clients normally run with **standard user privileges**, while the kernel driver must keep its device ACL restricted to prevent direct access from unprivileged processes. Standard defensive designs decouple this into three tiers:

```text
[Standard User]  Game Client (Game.exe)
       ▲  Controlled IPC (Named Pipe / local channel for status & heartbeat)
       ▼
[LocalSystem]    Privileged Guard Service (ACService.exe, Windows Service)
       ▲  DeviceIoControl (\\.\JakeIO, restricted to SY/BA or SY-only)
       ▼
[Ring 0 Kernel]  Kernel Driver (IoDriver.sys)
```

### 6.2 Security Boundaries per Tier

1. **Kernel Driver (Ring 0)**: SDDL can be tightened further to Local System only (`D:P(A;;GA;;;SY)`), blocking even non-SYSTEM admin tools, paired with caller validation and exclusive session tracking in `IRP_MJ_CREATE`.
2. **Privileged Guard Service (`ACService.exe`)**: Runs as a Windows Service, acting as the trusted bridge and watchdog that manages the driver, collects structured kernel telemetry, and maintains heartbeat integrity.
3. **Game Client (Standard User)**: Runs without elevation and never holds a direct handle to the driver device.

---

## 07. Two Standard Kernel-to-User Event Delivery Channels

Evolution path: Extending synchronous request/response into kernel-initiated structured event delivery

Because kernel callbacks cannot directly invoke user-mode functions, structured events are typically delivered to the privileged user-mode service via two compatible, reusable standard mechanisms:

| Approach | Mechanics | Strengths | Trade-offs & Key Requirements |
| --- | --- | --- | --- |
| **A: Fixed-Size Kernel Ring Buffer + Batched Polling (Recommended first step)** | Driver maintains a bounded NonPagedPool ring buffer guarded by `KSPIN_LOCK` (overwrites oldest on full and tracks drop count); callbacks enqueue in O(1) without stalling target threads; service polls periodically via `DeviceIoControl` | Simple state machine, no IRP cancellation races, predictable throughput, low BSOD risk | Bounded polling latency; light periodic syscalls when idle |
| **B: Inverted Call (Pending Asynchronous IRPs)** | User service pre-submits `OVERLAPPED` async IOCTLs; driver calls `IoMarkIrpPending` and queues them returning `STATUS_PENDING` when idle; kernel events dequeue and `IoCompleteRequest` an IRP immediately | Sub-millisecond real-time wakeup, zero idle polling overhead | Requires Cancel-Safe Queues (`IoCsq*`) and proper `IRP_MJ_CLEANUP` cancellation to prevent exit hangs or race BSODs |

> Note: When a filesystem Minifilter is introduced, `FltSendMessage` provides a built-in, safe bidirectional communication port following the same underlying asynchronous notification model.
