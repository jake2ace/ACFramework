[English](./README.md) · **简体中文**

# ACFramework

一个**长期维护的开源反作弊（Anti-Cheat）基础框架与个人 Windows 内核学习项目**。

> **核心定位**：纯走**兼容性**与**可复用性**路线——全程采用微软公开标准 WDM / WDK 接口，不依赖硬编码未公开内核偏移、不提供攻击性原语，力求跨 Windows 版本稳定、结构清晰、模块可直接复用到后续防御工程中。

- 底层原理与攻防双视角学习笔记：[SECURITY_NOTES.zh-CN.md](./SECURITY_NOTES.zh-CN.md)（[English](./SECURITY_NOTES.md)，持续更新）

---

## 当前阶段（Phase 1：标准安全通信底座）

目前已完成用户态客户端（`IoApp.exe`）与内核态驱动（`IoDriver.sys`）之间基于标准 I/O（`DO_BUFFERED_IO` + `METHOD_BUFFERED`）和严格设备权限控制（`IoCreateDeviceSecure` + `FILE_DEVICE_SECURE_OPEN`）的可复用通信底座。后续具体检测与防护模块将在持续学习过程中逐步演进，当前仓库专注沉淀干净、稳定、易扩展的底层通信代码与机制笔记。

### 一次请求是怎么走的

```text
用户态 IoApp.exe                              内核态 IoDriver.sys
─────────────────                            ──────────────────────
driver.Add(100, 23)
   │  DriverClient.h
   ▼
DeviceIoControl(...)  ──► Windows 打包成 IRP ──►  DispatchRequest   Driver.cpp
                                                      │ 按类型分发
                                                      ▼
                                                  OnCommand         CustomRequests.cpp
                                                      │ 按命令码分发
                                                      ▼
                                                  OnAdd：取输入、计算、写输出
                                                      │
返回 123        ◄──  Windows 复制结果   ◄──────  request.Complete()
```

### 用户态调用与内核处理映射

| 类型 | 用户态（`DriverClient`） | Windows API | 驱动函数 |
| --- | --- | --- | --- |
| 正常请求 | 构造函数 | `CreateFileW` | `OnOpen` |
| 正常请求 | `WriteMessage` | `WriteFile` | `OnWrite` |
| 正常请求 | `ReadMessage` | `ReadFile` | `OnRead` |
| 正常请求 | 析构函数 | `CloseHandle` | `OnClose` |
| 自定义：有输入，有输出 | `Add` | `DeviceIoControl` | `OnAdd` |
| 自定义：有输入，有输出 | `Multiply` | `DeviceIoControl` | `OnMultiple` |
| 自定义：无输入，有输出 | `GetStatus` | `DeviceIoControl` | `OnGetStatus` |
| 自定义：有输入，无输出 | `SetLogging` | `DeviceIoControl` | `OnSetLogging` |
| 自定义：无输入，无输出 | `ClearMessage` | `DeviceIoControl` | `OnClearMessage` |

---

## 目录与建议阅读顺序

1. `shared/Protocol.h`：双端共享通信协议（设备名、IOCTL 命令码、定宽结构体与 `static_assert` 校验、协议版本号）
2. `app/main.cpp`：命令行入口与通信自测演示
3. `app/DriverClient.h`：用户态 RAII 设备通信封装
4. `driver/Driver.cpp`：驱动加载（`DriverEntry`）、设备安全描述符创建、IRP 总分发与卸载
5. `driver/NormalRequests.cpp`：`ReadFile` / `WriteFile` / `CreateFile` / `CloseHandle` 处理
6. `driver/CustomRequests.cpp`：`DeviceIoControl` 自定义命令分发与实现
7. `driver/IoRequest.h`：IRP 安全封装（自动长度校验、拷贝隔离与统一 `IoCompleteRequest`）
8. `driver/DriverState.h`：全局状态结构、局部 `AutoLock`（`FAST_MUTEX` RAII）与原子开关日志宏
9. `app/DriverService.h` & `app/WindowsError.h`：SCM 驱动服务安装卸载与错误码友好提示
10. [SECURITY_NOTES.zh-CN.md](./SECURITY_NOTES.zh-CN.md)：设备 ACL、LPE 与 BYOVD 边界、`METHOD_BUFFERED` 陷阱、IRQL/锁选型、内核 C++ 限制、`CLEANUP/CLOSE` 时序、WoW64 对齐与 GUID 覆盖机制等攻防双视角笔记

---

## 编译与测试

### 编译环境

- Visual Studio 2019 / 2022（勾选“使用 C++ 的桌面开发”）
- 与 SDK 版本匹配的 [Windows Driver Kit (WDK)](https://learn.microsoft.com/windows-hardware/drivers/download-the-wdk)

打开 `IoFramework.sln`，选择 `Debug | x64` 或 `Release | x64` 生成解决方案，输出位于 `bin\<Configuration>\`（包含 `IoApp.exe` 和 `IoDriver.sys`）。

### 虚拟机测试步骤

> 请务必在隔离虚拟机中测试并提前创建快照。

1. 在虚拟机中关闭 Secure Boot，使用管理员命令行开启测试签名并重启：
   ```cmd
   bcdedit /set testsigning on
   ```
2. 将 `IoApp.exe` 与 `IoDriver.sys` 复制到虚拟机同一本地目录（勿放于共享文件夹）。
3. 使用管理员命令行执行：
   ```cmd
   IoApp install
   IoApp demo
   IoApp uninstall
   ```
4. 驱动日志可通过管理员模式运行 Sysinternals DebugView 并勾选 `Capture -> Capture Kernel` 查看（前缀 `[JAKE BLUE TEAM]`）。
5. 测试结束后可执行 `bcdedit /set testsigning off` 并重启恢复。

---

## 扩展新命令的三步规范

1. **`shared/Protocol.h`**：分配新编号 `MakeCommand(n)`，定义仅使用定宽整型（`INT32/UINT32/INT64/UINT64`）的输入输出结构体，添加 `static_assert(sizeof(...) == ...)`，并同步递增 `kVersion`。
2. **`driver/CustomRequests.cpp`**：编写对应的 `OnXxx(IoRequest& request)` 函数（先 `ReadInput` 拷贝本地副本、输出结构体先零初始化再 `WriteOutput`），并在 `OnCommand` 的 `switch` 中登记。
3. **`app/DriverClient.h`**：添加强类型封装方法调用 `SendCommand`，并在 `app/main.cpp` 中补充自测。

> **二次开发提醒**：如基于本项目构建独立驱动，请务必替换 `driver/Driver.cpp` 中的 `kDeviceClassGuid`（使用 PowerShell `[guid]::NewGuid()` 生成新值，切勿使用全零或沿用公开示例 GUID），详见 [SECURITY_NOTES.zh-CN.md](./SECURITY_NOTES.zh-CN.md#52-iocreatedevicesecure-的-deviceclassguid-注册表覆盖陷阱)。

---

## 内核编码铁律

- **绝不信任任何用户输入**：长度、边界与数值必须校验，`ReadInput` / `WriteOutput` 负责严格长度把关。
- **遵守内核 C++ 边界**：禁止在内核使用 `std::string`、`std::vector`、`new`、`throw`，全局状态不得依赖 C++ 构造函数自动初始化。
- **严守锁与 IRQL 规则**：共享状态访问必须加锁，切勿递归加 `FAST_MUTEX`，亦不可在 `DISPATCH_LEVEL` 使用可睡眠锁。
- **严守最小权限边界**：设备仅向 `SY/BA` 开放并强制开启 `FILE_DEVICE_SECURE_OPEN`，避免将驱动演变为可被滥用的 BYOVD 攻击面。

---

## License

本项目采用 [MIT License](./LICENSE) 开源。
