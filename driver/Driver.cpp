// ============================================================================
// Driver.cpp —— 驱动的入口：加载、卸载、分发请求
// 读驱动代码请从这个文件最下面的 DriverEntry 开始。
// ============================================================================
#include <ntddk.h>
#include <wdmsec.h>        // IoCreateDeviceSecure，需要链接 wdmsec.lib
#include "DriverState.h"
#include "Handlers.h"

DriverState g_state;

extern "C" DRIVER_INITIALIZE DriverEntry;
static DRIVER_DISPATCH DispatchRequest;
static DRIVER_UNLOAD OnUnload;

// 本设备的专属类 GUID（已为本项目独立生成，切勿填全 0 或复用他人旧 GUID）。
// 原因：IoCreateDeviceSecure 里的 SDDL 只是“默认权限”；如果注册表
// HKLM\SYSTEM\CurrentControlSet\Control\Class\<GUID> 里已存在该 GUID 的权限配置，
// 系统会优先用注册表覆盖代码里的 SDDL。二次开发请用 [guid]::NewGuid() 替换为自己的新 GUID。
// {5E389CAA-72CB-4B64-B8CC-4B36DBD42E35}
static const GUID kDeviceClassGuid = {
    0x5e389caa, 0x72cb, 0x4b64, {0xb8, 0xcc, 0x4b, 0x36, 0xdb, 0xd4, 0x2e, 0x35}};

// ---------------------------------------------------------------------------
// 总入口：所有请求都先到这里，再按类型分给具体的处理函数
// ---------------------------------------------------------------------------
static NTSTATUS DispatchRequest(PDEVICE_OBJECT /*device*/, PIRP irp) {
    IoRequest request(irp);
    NTSTATUS status;

    switch (request.Type()) {
        // 正常请求
        case IRP_MJ_CREATE: status = OnOpen(request);  break;
        case IRP_MJ_CLOSE:  status = OnClose(request); break;
        case IRP_MJ_READ:   status = OnRead(request);  break;
        case IRP_MJ_WRITE:  status = OnWrite(request); break;

        // 自定义请求
        case IRP_MJ_DEVICE_CONTROL: status = OnCommand(request); break;

        default: status = STATUS_INVALID_DEVICE_REQUEST; break;
    }

    // 处理函数只负责返回结果，“签收”统一在这里做，不会漏掉也不会重复。
    return request.Complete(status);
}

// ---------------------------------------------------------------------------
// 卸载：把 DriverEntry 里创建的东西按相反顺序删掉
// ---------------------------------------------------------------------------
static void OnUnload(PDRIVER_OBJECT driver) {
    UNICODE_STRING linkName;
    RtlInitUnicodeString(&linkName, Protocol::kLinkName);

    IoDeleteSymbolicLink(&linkName);
    IoDeleteDevice(driver->DeviceObject);
    LOG("driver unloaded");
}

// ---------------------------------------------------------------------------
// 加载：相当于驱动的 main 函数
// ---------------------------------------------------------------------------
extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING /*registryPath*/) {
    // 1. 初始化全局数据（其余字段默认就是 0）
    ExInitializeFastMutex(&g_state.lock);
    g_state.loggingEnabled = 1;

    // 2. 登记处理函数
    driver->DriverUnload = OnUnload;
    driver->MajorFunction[IRP_MJ_CREATE]         = DispatchRequest;
    driver->MajorFunction[IRP_MJ_CLOSE]          = DispatchRequest;
    driver->MajorFunction[IRP_MJ_READ]           = DispatchRequest;
    driver->MajorFunction[IRP_MJ_WRITE]          = DispatchRequest;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchRequest;

    // 3. 创建设备，用户态就是和它通信
    UNICODE_STRING deviceName, linkName, security;
    RtlInitUnicodeString(&deviceName, Protocol::kDeviceName);
    RtlInitUnicodeString(&linkName, Protocol::kLinkName);

    // 权限：只有系统 (SY) 和管理员 (BA) 能打开设备，普通用户会得到“拒绝访问”。
    RtlInitUnicodeString(&security, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");

    PDEVICE_OBJECT device = nullptr;
    NTSTATUS status = IoCreateDeviceSecure(
        driver, 0, &deviceName, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
        FALSE, &security, &kDeviceClassGuid, &device); // 这里的权限校验 很严格啊 
    if (!NT_SUCCESS(status)) {
        LOG("create device failed: 0x%08X", static_cast<unsigned>(status));
        return status;
    }

    // 让 ReadFile / WriteFile 也由系统复制数据，效果和 METHOD_BUFFERED 一样。
    device->Flags |= DO_BUFFERED_IO;

    // 4. 创建别名，用户态才能用 \\.\JakeIO 找到设备
    status = IoCreateSymbolicLink(&linkName, &deviceName);
    if (!NT_SUCCESS(status)) {
        LOG("create symbolic link failed: 0x%08X", static_cast<unsigned>(status));
        IoDeleteDevice(device);
        return status;
    }

    LOG("driver loaded");
    return STATUS_SUCCESS;
}
