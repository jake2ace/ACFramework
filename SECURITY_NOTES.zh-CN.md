[English](./SECURITY_NOTES.md) · **简体中文**

# ACFramework 底层机制与攻防双视角学习笔记

本文档记录 `ACFramework`（基于 Windows 标准 WDM 接口的开源内核通信底座）在学习与构建过程中沉淀的底层原理、安全边界与攻防双视角思考，作为长期维护与工程自检的参考记录。

---

## 01. 设备访问控制、缓冲机制与 LPE / BYOVD 边界

对应源码：`driver/Driver.cpp`、`shared/Protocol.h`

### 1.1 `IoCreateDeviceSecure` 与 SDDL 权限收口

- **机制**：常规 `IoCreateDevice` 创建的命名设备如果没有额外设置安全描述符，默认 DACL 往往允许非特权用户（如普通用户 / `Authenticated Users`）打开句柄；使用 `IoCreateDeviceSecure`（需链接 `wdmsec.lib`）可以在设备创建瞬间原子地绑定严格 DACL。
- **当前 SDDL 拆解**：`D:P(A;;GA;;;SY)(A;;GA;;;BA)`
  - `D:` —— DACL（自主访问控制列表，决定谁可以访问对象）
  - `P` —— Protected（阻止从父容器继承更宽松的权限）
  - `(A;;GA;;;SY)` —— Allow + Generic All（完全控制）+ Local System (`SY`)
  - `(A;;GA;;;BA)` —— Allow + Generic All（完全控制）+ Built-in Administrators (`BA`)

### 1.2 `FILE_DEVICE_SECURE_OPEN` 与子路径绕过

- **漏洞原理（攻击视角）**：
  - 用户态调用 `CreateFileW(L"\\\\.\\JakeIO", ...)` 时，I/O 管理器会按设备对象 `\Device\JakeIO` 的 DACL 执行访问校验，普通用户会被 `STATUS_ACCESS_DENIED` 拦截。
  - 若设备创建时**未设置** `FILE_DEVICE_SECURE_OPEN`（`Characteristics` 缺少 `0x100`），低权限用户可以通过追加任意子路径的方式调用 `CreateFileW(L"\\\\.\\JakeIO\\anything", ...)`。
  - 对象管理器看到剩余路径 `\anything` 后，会认为请求打开的是设备内部命名空间而非设备本身，从而**跳过设备对象 DACL 检查**，直接将 `IRP_MJ_CREATE` 分发给驱动的 `OnOpen`。若驱动在 `IRP_MJ_CREATE` 中未校验 `FileObject->FileName` 与调用者身份而直接返回 `STATUS_SUCCESS`，低权限进程即可绕过 SDDL 拿到有效设备句柄并下发任意 IOCTL。
- **防御结论（蓝队视角）**：创建命名设备时必须同时设置 `FILE_DEVICE_SECURE_OPEN`，强制 I/O 管理器对设备根路径及所有子路径打开操作统一执行设备对象 DACL 校验。

### 1.3 核心辨析：LPE 与 BYOVD 的本质区别

| 维度 | LPE（本地权限提升） | BYOVD（自带易受攻击驱动） |
| --- | --- | --- |
| 攻击者初始权限 | 普通低权限用户（无法自行加载驱动） | 管理员权限（具备 `SeLoadDriverPrivilege`，可自行安装启动合法签名驱动） |
| 攻击目标 | 提升至 `SYSTEM` / 穿透内核边界 | 利用已签名的合法驱动进入 Ring 0，绕过 DSE、杀掉 PPL 保护的 EDR 或读写受保护游戏内存 |
| 设备 ACL 的作用 | **有效防线**：`SY/BA` + `FILE_DEVICE_SECURE_OPEN` 可直接拦截普通用户打开设备 | **无法单独拦截**：攻击者本身就在 `BA` 组内，可直接打开仅允许管理员访问的设备 |

- **反作弊驱动防沦为 BYOVD 的三条硬原则**：
  1. **能力最小化（最核心）**：绝不在 IOCTL 中暴露“通用任意地址物理/虚拟内存读写”、“任意 PID 强杀”、“任意 MSR / IO 端口写入”等裸原语。检测逻辑与响应策略尽量在内核侧闭环，用户态只接收结构化遥测/告警与受控状态。
  2. **调用方强身份校验**：不能只依赖设备 SDDL。在 `IRP_MJ_CREATE` 阶段应进一步校验打开者的进程身份（例如限定受信任守护进程/主程序路径、代码签名校验、会话握手/独占连接），拒绝未知管理员进程随意连接并滥用接口。
  3. **上线前安全自检清单**：
     - **动态检查**：WinDbg 执行 `!devobj \Device\<DeviceName>`，核对 `SecurityDescriptor` 权限范围以及 `Characteristics` 是否包含 `0x00000100`（`FILE_DEVICE_SECURE_OPEN`）。
     - **静态审查**：检查导入表是否使用 `IoCreateDeviceSecure`（或等价 `ObSetSecurityObjectByPointer`），审查 `IRP_MJ_CREATE` 是否放行任意调用者，逐条核查 `IRP_MJ_DEVICE_CONTROL` 是否暴露通用危险原语。

### 1.4 `DO_BUFFERED_IO` 与 `METHOD_BUFFERED` 的作用边界

- **`device->Flags |= DO_BUFFERED_IO`**：只作用于 **`IRP_MJ_READ` / `IRP_MJ_WRITE`**（即 `ReadFile` / `WriteFile`）。
- **`CTL_CODE(..., METHOD_BUFFERED, ...)`**：编码在 IOCTL 码的最低 2 bit 中，只作用于 **`IRP_MJ_DEVICE_CONTROL`**（即 `DeviceIoControl`），每条命令独立指定缓冲方式。
- **缺省退化风险**：两者互不替代。如果误删 `DO_BUFFERED_IO`，`DeviceIoControl` 仍走 `METHOD_BUFFERED` 正常使用 `SystemBuffer`；但 `ReadFile / WriteFile` 因设备既无 `DO_BUFFERED_IO` 又无 `DO_DIRECT_IO`，会退化为 **Neither I/O**，`irp->AssociatedIrp.SystemBuffer` 为 `NULL`（用户指针落在 `irp->UserBuffer`）。驱动若仍按 `SystemBuffer` 解引用拷贝，将直接触发 `0x50 PAGE_FAULT_IN_NONPAGED_AREA` 蓝屏。

---

## 02. `METHOD_BUFFERED` 缓冲复用、长度校验与 `IoStatus.Information` 陷阱

对应源码：`driver/IoRequest.h`、`driver/NormalRequests.cpp`、`driver/CustomRequests.cpp`

### 2.1 输入输出共用同一块 `SystemBuffer`

- **机制**：在 `METHOD_BUFFERED` 下，I/O 管理器仅在非分页池（NonPagedPool）中分配**一块** `SystemBuffer`，大小为 `max(InputBufferLength, OutputBufferLength)`。请求进入前系统将用户态输入拷入该缓冲，请求完成后将同一块缓冲的前 `IoStatus.Information` 字节拷回用户态输出缓冲。
- **为什么必须先拷贝到本地变量**：如果直接强转 `Buffer()` 指针边读输入边往 `Buffer()` 写输出，先写入的输出字段会直接覆盖还未读取的输入字段。
- **演进至反作弊的延伸防线（Double Fetch / TOCTOU）**：虽然 `METHOD_BUFFERED` 已由系统完成内核拷贝、不存在用户态并发篡改，但养成“校验长度 -> 一次性完整拷贝至内核局部变量 -> 全程仅消费本地副本”的习惯，在后续引入共享内存 / `METHOD_NEITHER` 高吞吐遥测通道时，能够直接规避经典的 **Double Fetch（双取竞态）漏洞**。

### 2.2 输入 `!=` 与输出 `<` 的校验语义及 `length == 0` 空指针边界

- **输入严格等于（`InputBufferLength != sizeof(T)`）**：协议契约要求精确匹配；过小会引发内核池越界读，过大说明调用方结构体或协议版本错位，必须直接拒绝。
- **输出不小于（`OutputBufferLength < sizeof(T)`）**：调用方可能提供大于 `sizeof(T)` 的通用接收缓冲区，只要装得下即可安全写入并通过 `Information = sizeof(T)` 告知有效字节数；若小于 `sizeof(T)` 仍强行写入，将触发**内核非分页池溢出（Pool Buffer Overflow）**，破坏相邻池块 `_POOL_HEADER`，轻则蓝屏，重则演变为内核任意写漏洞。
- **`length == 0` 时 `SystemBuffer` 为 `NULL`**：当 `ReadFile/WriteFile` 长度为 0，或 `DeviceIoControl` 输入输出长度均为 0 时，I/O 管理器不会分配 `SystemBuffer`（值为 `NULL`）。因此 `OnWrite / OnRead` 在拷贝前必须判断 `if (length > 0)`，避免向 `RtlCopyMemory` 传入空指针。

### 2.3 `IoStatus.Information` 写错引发的两类内核安全漏洞

驱动调用 `IoCompleteRequest` 后，I/O 管理器在 `IopCompleteRequest` 中按 `IoStatus.Information` 指定的字节数将 `SystemBuffer` 拷回用户态 `UserBuffer` 并回填 `lpBytesReturned`，随后释放 `SystemBuffer`。

1. **内核未初始化内存泄露（Info Leak / 绕过 KASLR）**：
   - `SystemBuffer` 分配自内核池且**不会自动清零**，若输入长度小于输出长度，多出的尾部内存残留着先前释放的内核脏数据（可能包含内核地址、池元数据等）。
   - 如果输出结构体未先零初始化（`= {}` / `RtlZeroMemory`）导致**结构体对齐填充字节（padding）**残留垃圾，或代码写漏了字段、失败路径未将 `Information` 清零，I/O 管理器会把内核池脏数据直接拷给用户态，成为泄露内核基址绕过 KASLR 的经典通道。
2. **越界拷贝（`Information > OutputBufferLength`）**：
   - 若将 `Information` 误填为超过 `OutputBufferLength` 的值，`IopCompleteRequest` 会按该值从 `SystemBuffer` 越界读取并向用户态 `UserBuffer` 越界写入，导致相邻内核池数据泄露、越界读未映射页蓝屏或踩坏用户态内存。
- **防御结论**：所有返回结构体一律先零初始化；长度严格通过封装方法 `WriteOutput` 校验后才更新 `m_bytesReturned`；`Complete()` 在 `!NT_SUCCESS(status)` 时必须强制将 `IoStatus.Information` 置为 `0`。

---

## 03. IRQL、内核锁选型与并发蓝屏 / 死锁边界

对应源码：`driver/DriverState.h`、`driver/CustomRequests.cpp`、`driver/NormalRequests.cpp`

### 3.1 Windows 内核三大常用 IRQL 阶梯

| IRQL 级别 | 数值 | 典型运行场景 | 允许睡眠/阻塞等待 | 允许访问分页内存 |
| --- | --- | --- | --- | --- |
| `PASSIVE_LEVEL` | 0 | `DriverEntry`、`OnUnload`、普通 `IRP_MJ_*` 分发例程 | 允许 | 允许 |
| `APC_LEVEL` | 1 | 持有 `FAST_MUTEX` / 禁用内核 APC 期间 | 允许 | 允许 |
| `DISPATCH_LEVEL` | 2 | 线程调度器、DPC、内核定时器、持有 `KSPIN_LOCK` 期间 | **禁止（蓝屏）** | **禁止（`0x0A` 蓝屏）** |

- **核心铁律**：在 `DISPATCH_LEVEL` 下当前 CPU 核的线程调度被冻结，绝不能调用任何会睡眠的等待函数，也绝不能触发缺页异常（访问分页池或被换出的代码/数据），否则直接触发 `0x0A IRQL_NOT_LESS_OR_EQUAL` 或 `ATTEMPTED_SWITCH_FROM_DPC` 蓝屏。

### 3.2 `FAST_MUTEX` 的两个硬约束

1. **不可递归加锁**：`ExAcquireFastMutex` 会把当前线程 IRQL 提升至 `APC_LEVEL`（防止持锁期间被外部挂起 APC 卡死导致其他等锁线程饥饿），但**不支持同一线程重入**；同线程二次加锁必定永久死锁。因此 `OnCommand` 中用独立大括号 `{ AutoLock lock(g_state.lock); ... }` 缩小锁作用域，确保在进入 `OnGetStatus` / `OnClearMessage` 前完成释放。
2. **禁止在 `DISPATCH_LEVEL` 使用**：`FAST_MUTEX` 竞争时会挂起线程睡眠，且操作 IRQL 假设调用方 `<= APC_LEVEL`。在反作弊的 DPC / 定时器 / 自旋锁保护路径中严禁使用 `FAST_MUTEX`。

### 3.3 反作弊场景下的内核锁选型速查

- **仅 `PASSIVE_LEVEL` 独占写少读少**：`FAST_MUTEX`（轻量、屏蔽普通内核 APC）。
- **仅 `PASSIVE_LEVEL` 读多写少**（如受保护进程列表、受信任模块白名单）：`EX_PUSH_LOCK` 或 `ERESOURCE`（允许多个读者并发进入，避免高并发检测回调被串行化卡顿）。
- **`<= DISPATCH_LEVEL` 跨高 IRQL 共享状态**（如遥测环形缓冲、DPC 采样数据）：`KSPIN_LOCK` 或读写自旋锁 `EX_SPIN_LOCK`，且被保护数据必须位于 **非分页池（`NonPagedPoolNx`）**，持锁代码必须短平快。
- **单 32/64 位整型标志与计数器**（如 `g_state.loggingEnabled`）：`volatile LONG` + `Interlocked*` 原子指令（x64 下对应 `lock` 前缀指令）。它不参与互斥锁竞争，既避免在已持有 `g_state.lock` 的临界区内调用 `LOG(...)` 时发生递归死锁，也能在任意 IRQL 下安全读写，`volatile` 则防止编译器缓存寄存器导致多核可见性失效。

---

## 04. 内核 C++ 运行时边界、卸载引用计数与 `CLEANUP` / `CLOSE` 时序

对应源码：`driver/DriverState.h`、`driver/Driver.cpp`、`app/WindowsError.h`

### 4.1 为什么全局对象不能靠构造函数初始化，而局部 RAII 可以？

- **用户态 `.exe`**：真正入口是 CRT（如 `mainCRTStartup`），在进入 `main` 前会自动遍历 PE 中的 `.CRT$XCA ~ .CRT$XCZ` 表执行全局对象构造，退出时通过 `atexit` 执行全局析构。
- **内核态 `.sys`**：没有用户态 CRT 启动/退出流程。内核加载驱动后经 `GsDriverEntry` 直接进入 `DriverEntry`，**不会执行全局对象的构造函数**，卸载时也不会执行全局析构函数。
- **工程约定**：
  - 全局状态（如 `DriverState g_state`）必须保持为无自定义构造/析构的平凡数据结构（落在 `.bss` 段默认全零），在 `DriverEntry` 中显式初始化、在 `OnUnload` 中显式反初始化。
  - 函数内局部对象（如 `AutoLock`、`IoRequest`）的构造与析构由编译器直接生成在作用域入口与出口处，不依赖 CRT，可在内核安全使用 RAII，避免中途 `return` 遗漏解锁或漏调 `IoCompleteRequest`。

### 4.2 驱动卸载滞留机制与 `IRP_MJ_CLEANUP` vs `IRP_MJ_CLOSE`

- **卸载拦截机制**：只要仍有用户态进程持有设备句柄，`DEVICE_OBJECT::ReferenceCount > 0`。此时执行 `ControlService(STOP)` + `DeleteService` 不会立刻调用 `OnUnload`，服务会停留在待删除状态（再次操作会触发 `ERROR_SERVICE_MARKED_FOR_DELETE`），直到所有句柄关闭且内核引用计数归零，I/O 管理器才会异步调用 `OnUnload` 并卸载驱动镜像。
- **`IRP_MJ_CLEANUP`（先触发）与 `IRP_MJ_CLOSE`（后触发）的精确区别**：

| IRP | 触发时机 | 执行上下文 | 核心职责 |
| --- | --- | --- | --- |
| `IRP_MJ_CLEANUP` | `FILE_OBJECT` 的最后一个用户态句柄关闭（`HandleCount == 0`） | 同步执行于调用 `CloseHandle`（或进程退出清理）的线程上下文 | 取消该句柄上所有处于 Pending（挂起）状态的异步 IRP；感知客户端断开并清理会话绑定 |
| `IRP_MJ_CLOSE` | `FILE_OBJECT` 的所有内核指针引用也全部归零（`PointerCount == 0`） | 任意线程上下文（未必是原客户端进程） | 释放附着在 `FileObject->FsContext` 上的最终底层内存 |

- **演进至反作弊通信框架的必踩坑**：当前 Demo 所有 IRP 均同步完成，未注册 `IRP_MJ_CLEANUP` 仍可正常工作；但后续若引入 **Inverted Call（反向调用：用户态发异步 IOCTL 由内核 `IoMarkIrpPending` 挂起，用于内核主动推送反作弊检测事件）**，必须实现 `IRP_MJ_CLEANUP` 并在其中取消挂起 IRP，否则 Pending IRP 会一直占用 `PointerCount`，导致客户端退出卡死、驱动永远无法卸载。

---

## 05. 跨 32/64 位协议布局安全与 `DeviceClassGuid` 覆盖陷阱

对应源码：`shared/Protocol.h`、`driver/Driver.cpp`

### 5.1 为什么通信结构体禁止 `void*` / `size_t`？

- **WoW64 跨位宽场景**：64 位 Windows 上驱动永远是 64 位，但大量游戏客户端、启动器或兼容模块是 32 位（WoW64）进程。
- 若通信结构体混入 `void*`、`HANDLE` 或 `size_t`，32 位客户端按 4 字节打包，64 位驱动按 8 字节解包，直接导致 `InputBufferLength` 校验失败或字段偏移彻底错位。
- **反作弊协议铁律**：
  1. 一律使用定宽类型（`UINT32`、`INT32`、`UINT64`、`INT64`），用户态指针/句柄一律零扩展转 `UINT64` 传递。
  2. 配合 `static_assert(sizeof(T) == ...)` 在编译期锁死结构体尺寸；若字段间存在自然对齐空洞，显式补齐 `UINT32 reserved` 并在发送/返回前全零初始化，避免对齐 padding 泄露内核未初始化内存。
  3. 协议变更同步递增 `kVersion`（或拆分为主/次版本号），在握手阶段即拦截客户端与驱动版本不匹配。

### 5.2 `IoCreateDeviceSecure` 的 `DeviceClassGuid` 注册表覆盖陷阱

- **两级权限优先级机制**：`IoCreateDeviceSecure` 的 SDDL 参数名为 `DefaultSDDLString`（默认安全描述符）。创建设备时，系统按传入的 `DeviceClassGuid` 执行两级查找：
  1. **第 1 优先级（注册表覆写）**：先查询 `HKLM\SYSTEM\CurrentControlSet\Control\Class\<GUID>\Properties` 下是否已存在安全描述符配置；**若存在，直接采用注册表配置并忽略代码中的 SDDL**。
  2. **第 2 优先级（代码默认）**：仅当注册表中不存在该 GUID 的覆盖记录时，才生效代码传入的 `D:P(A;;GA;;;SY)(A;;GA;;;BA)`。
- **撞车场景**：若直接沿用模板旧 GUID（或错误填写全零 `GUID_NULL`），一旦目标机器上已有其他使用同一 GUID 的驱动在注册表里配置了宽松权限（例如允许 `Everyone` 访问），本驱动的设备权限也会被连带覆写放宽。
- **工程约定**：本项目使用独立新生成的专属 GUID（确保开箱编译可用）；任何基于本框架二次开发独立驱动的使用者，部署前应通过 PowerShell `[guid]::NewGuid()` 或 Visual Studio `Create GUID` 替换为自己的唯一 GUID，切勿复用他人 GUID 或填全零。

---

## 06. 反作弊三层权限隔离通信架构（游戏 / 守护服务 / 驱动）

对应演进方向：`driver/Driver.cpp`（SDDL 权限收口） -> 开源小型反作弊通信底座

### 6.1 权限矛盾与三层解耦模型

玩家运行的游戏进程通常处于**普通非管理员权限**，而内核驱动为了防止普通进程直连与滥用，设备 SDDL 必须保持高权限隔离。主流反作弊（如 BEService / EAC Service / vgc）通过三层结构解决该矛盾：

```text
[普通用户权限] 游戏客户端 (Game.exe)
       ▲  受控 IPC（具名管道 Named Pipe / 本地通道，仅交换心跳与状态）
       ▼
[SYSTEM 权限]  反作弊守护服务 (ACService.exe，Windows Service)
       ▲  DeviceIoControl (\\.\JakeIO，严格限制仅 SY/BA 或仅 SY 打开)
       ▼
[Ring 0 内核]  反作弊内核驱动 (IoDriver.sys)
```

### 6.2 各层安全边界与防滥用设计

1. **内核驱动层（Ring 0）**：
   - 设备 SDDL 可进一步收紧至仅允许 Local System（`D:P(A;;GA;;;SY)`），连普通管理员进程也无法直接打开设备；再结合 `IRP_MJ_CREATE` 中的调用方进程校验与独占会话控制，最大程度压低 BYOVD 风险。
   - 保护与检测逻辑闭环在内核侧，通过进程创建回调或守护服务受控注册获取受保护的 `GamePID`，绝不暴露通用任意内存读写 / 任意进程强杀原语。
2. **特权守护服务层（`ACService.exe`）**：
   - 以 Windows 系统服务运行，充当看门狗与可信中转：负责加载/连接驱动、下发配置、拉取内核遥测告警，并与远端校验心跳（防止本地强杀服务或卸载驱动后绕过检测）。
3. **游戏客户端层（普通权限）**：
   - 无需提权运行、不直接持有驱动设备句柄；即便游戏进程被用户态注入，攻击者也无法直接向驱动下发敏感 IOCTL。

---

## 07. 内核向用户态推送事件的两种主流通信管道

对应演进方向：从同步“用户问、内核答”扩展为“内核主动向用户态上报事件”

内核回调不能直接调用用户态函数，通常通过以下两种兼容且可复用的标准通信管道把结构化事件送回特权守护服务（`ACService.exe`）：

| 方案 | 工作机制 | 优点 | 缺点与关键注意事项 |
| --- | --- | --- | --- |
| **方案 A：内核定长环形队列 + 用户态批量轮询（推荐起步）** | 内核在非分页池维护定长 Ring Buffer（`KSPIN_LOCK` 保护，满则覆盖最旧项并记录丢包计数）；回调仅 O(1) 入队不阻塞目标线程；用户态定时 `DeviceIoControl` 批量拉取 | 实现简单、无复杂 IRP 取消竞态、吞吐稳定、极不易蓝屏 | 存在轮询间隔级延迟；空闲时有轻量定期调用 |
| **方案 B：Inverted Call（挂起异步 IRP 反向调用）** | 用户态通过 `OVERLAPPED` 预先投递若干异步 IOCTL；内核无事件时调 `IoMarkIrpPending` 挂起并返回 `STATUS_PENDING`；事件触发时摘出 IRP 填数据并 `IoCompleteRequest` | 微秒级实时推送、空闲零 CPU 空转 | 必须规范实现 Cancel-Safe Queue（`IoCsq*`）与 `IRP_MJ_CLEANUP`，否则退出易卡死或触发取消竞态蓝屏 |

> 注：引入文件系统过滤驱动（Minifilter）后，也可直接使用内核通信端口 `FltSendMessage`（底层同样基于安全的双向挂起消息机制）。
