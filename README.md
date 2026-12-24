**English** · [简体中文](./README.zh-CN.md)

# ACFramework

A **long-term maintained, open-source Windows Anti-Cheat foundation and personal Windows kernel learning project**.

> **Design Philosophy**: Focused strictly on **compatibility** and **reusability** — built exclusively on documented Microsoft WDM / WDK interfaces, free of hardcoded undocumented kernel offsets and offensive primitives, aiming for cross-version Windows stability and clean modular reuse in defensive engineering.

- Low-level internals and offensive/defensive engineering notes: [SECURITY_NOTES.md](./SECURITY_NOTES.md) ([简体中文](./SECURITY_NOTES.zh-CN.md))

---

## Current Stage (Phase 1: Standard Secure I/O Foundation)

Phase 1 delivers a clean, reusable user-mode (`IoApp.exe`) and kernel-mode (`IoDriver.sys`) communication base built on standard buffered I/O (`DO_BUFFERED_IO` + `METHOD_BUFFERED`) and hardened device ACLs (`IoCreateDeviceSecure` + `FILE_DEVICE_SECURE_OPEN`). Specific detection modules are intentionally kept out of scope at this stage while the repository focuses on solidifying a stable, extensible kernel foundation and documenting low-level security boundaries.

### Request Lifecycle

```text
User Mode (IoApp.exe)                         Kernel Mode (IoDriver.sys)
─────────────────────                         ──────────────────────────
driver.Add(100, 23)
   │  DriverClient.h
   ▼
DeviceIoControl(...)  ──► I/O Manager IRP ──► DispatchRequest     Driver.cpp
                                                   │ dispatch by major code
                                                   ▼
                                              OnCommand           CustomRequests.cpp
                                                   │ dispatch by IOCTL code
                                                   ▼
                                              OnAdd: copy input, compute, write output
                                                   │
returns 123           ◄── SystemBuffer copy ◄── request.Complete()
```

### User-Mode API to Driver Handler Mapping

| Category | User Mode (`DriverClient`) | Windows API | Driver Handler |
| --- | --- | --- | --- |
| Normal I/O | Constructor | `CreateFileW` | `OnOpen` |
| Normal I/O | `WriteMessage` | `WriteFile` | `OnWrite` |
| Normal I/O | `ReadMessage` | `ReadFile` | `OnRead` |
| Normal I/O | Destructor | `CloseHandle` | `OnClose` |
| Custom: Input + Output | `Add` | `DeviceIoControl` | `OnAdd` |
| Custom: Input + Output | `Multiply` | `DeviceIoControl` | `OnMultiple` |
| Custom: Output only | `GetStatus` | `DeviceIoControl` | `OnGetStatus` |
| Custom: Input only | `SetLogging` | `DeviceIoControl` | `OnSetLogging` |
| Custom: No payload | `ClearMessage` | `DeviceIoControl` | `OnClearMessage` |

---

## Layout & Recommended Reading Order

1. `shared/Protocol.h` — Shared protocol contract (device/symbolic link names, IOCTL codes, fixed-width POD structs with `static_assert` size checks, protocol version).
2. `app/main.cpp` — CLI entry point (`install | demo | uninstall`) and end-to-end self-test.
3. `app/DriverClient.h` — RAII user-mode communication wrapper around `HANDLE` and `DeviceIoControl`.
4. `driver/Driver.cpp` — `DriverEntry`, `IoCreateDeviceSecure` SDDL setup, unified IRP dispatcher, and `OnUnload`.
5. `driver/NormalRequests.cpp` — Handlers for `IRP_MJ_CREATE`, `IRP_MJ_CLOSE`, `IRP_MJ_READ`, and `IRP_MJ_WRITE`.
6. `driver/CustomRequests.cpp` — `IRP_MJ_DEVICE_CONTROL` command dispatch and handler implementations.
7. `driver/IoRequest.h` — Lightweight C++ IRP wrapper enforcing strict length checks, safe buffer copying, and single-point completion.
8. `driver/DriverState.h` — Global state layout, scoped `AutoLock` (`FAST_MUTEX` RAII), and lock-free atomic logging toggle.
9. `app/DriverService.h` & `app/WindowsError.h` — SCM driver service management and human-readable Win32 error diagnostics.
10. [SECURITY_NOTES.md](./SECURITY_NOTES.md) — Engineering notes covering device ACLs, LPE vs. BYOVD boundaries, `METHOD_BUFFERED` pitfalls, IRQL and lock selection, kernel C++ runtime limits, `CLEANUP` vs. `CLOSE` ordering, WoW64 struct alignment, `DeviceClassGuid` registry override traps, and kernel-to-user event channel designs.

---

## Build & Testing

### Requirements

- Visual Studio 2019 or 2022 with **Desktop development with C++**
- Matching Windows SDK and [Windows Driver Kit (WDK)](https://learn.microsoft.com/windows-hardware/drivers/download-the-wdk)

Open `IoFramework.sln`, select `Debug | x64` or `Release | x64`, and build the solution. Output binaries (`IoApp.exe` and `IoDriver.sys`) are written to `bin\<Configuration>\`.

### Virtual Machine Test Flow

> Always test kernel drivers inside an isolated virtual machine with a clean snapshot.

1. Disable Secure Boot in the VM, enable test-signing from an elevated prompt, and reboot:
   ```cmd
   bcdedit /set testsigning on
   ```
2. Copy `IoApp.exe` and `IoDriver.sys` into the same local directory inside the VM (avoid shared folders).
3. Run from an elevated command prompt:
   ```cmd
   IoApp install
   IoApp demo
   IoApp uninstall
   ```
4. View kernel logs via elevated Sysinternals DebugView with `Capture -> Capture Kernel` enabled (prefix: `[JAKE BLUE TEAM]`).
5. Restore after testing with `bcdedit /set testsigning off` and a reboot.

---

## Extending with New Commands (3 Steps)

1. **`shared/Protocol.h`**: Allocate a new `MakeCommand(n)` code, define fixed-width input/output structs (`INT32/UINT32/INT64/UINT64` only), add `static_assert(sizeof(...) == ...)`, and increment `kVersion`.
2. **`driver/CustomRequests.cpp`**: Implement `OnXxx(IoRequest& request)` (copy input locally via `ReadInput`, zero-initialize output before `WriteOutput`) and register it in `OnCommand`.
3. **`app/DriverClient.h`**: Add a strongly typed wrapper calling `SendCommand`, and exercise it in `app/main.cpp`.

> **Important for Downstream Projects**: Before shipping a derivative driver, replace `kDeviceClassGuid` in `driver/Driver.cpp` with your own freshly generated GUID (e.g., PowerShell `[guid]::NewGuid()`). Never reuse a template GUID or pass an all-zero `GUID_NULL`. See [SECURITY_NOTES.md](./SECURITY_NOTES.md#52-iocreatedevicesecure-deviceclassguid-registry-override-trap).

---

## Kernel Engineering Rules

- **Never trust user input**: Validate all lengths and boundaries; `ReadInput` / `WriteOutput` enforce contract sizes before touching buffers.
- **Respect kernel C++ limits**: No `std::string`, `std::vector`, `new`, `throw`, or non-trivial global constructors/destructors; initialize global state explicitly in `DriverEntry`.
- **Honor IRQL & locking contracts**: Always lock shared mutable state, never recursively acquire `FAST_MUTEX`, and never use sleepable locks at `DISPATCH_LEVEL`.
- **Minimize attack surface**: Keep device access restricted to `SY/BA` with `FILE_DEVICE_SECURE_OPEN` and never expose generic memory/process manipulation primitives over IOCTL.

---

## License

Released under the [MIT License](./LICENSE).
