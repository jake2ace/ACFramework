// ============================================================================
// DriverService.h —— 安装 / 启动 / 停止 / 删除驱动
//
// Windows 把驱动当作一种特殊的“服务”来管理，所以用的是服务管理器的 API。
// 这部分和通信无关，看不懂可以先跳过。
// ============================================================================
#pragma once
#include <filesystem>
#include <windows.h>
#include "WindowsError.h"

class DriverService {
public:
    // 安装并启动。返回 false 表示驱动本来就在运行。
    static bool Install(const std::filesystem::path& sysFile) {
        if (!std::filesystem::exists(sysFile)) {
            throw WindowsError("查找驱动文件 " + sysFile.u8string(), ERROR_FILE_NOT_FOUND);
        }

        ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE));
        if (!manager) throw WindowsError("打开服务管理器", GetLastError());

        ServiceHandle service(CreateServiceW(
            manager.Get(), kServiceName, kServiceName, SERVICE_START | SERVICE_CHANGE_CONFIG,
            SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
            sysFile.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr));

        if (!service) {
            if (GetLastError() != ERROR_SERVICE_EXISTS) {
                throw WindowsError("创建驱动服务", GetLastError());
            }
            // 以前装过：打开它，并把文件路径更新成现在这个。
            service.Reset(OpenServiceW(manager.Get(), kServiceName,
                                       SERVICE_START | SERVICE_CHANGE_CONFIG));
            if (!service) throw WindowsError("打开驱动服务", GetLastError());
            if (!ChangeServiceConfigW(service.Get(), SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
                                      SERVICE_NO_CHANGE, sysFile.c_str(), nullptr, nullptr,
                                      nullptr, nullptr, nullptr, nullptr)) {
                throw WindowsError("更新驱动路径", GetLastError());
            }
        }

        // 这一步会让系统加载 .sys，并调用驱动的 DriverEntry。
        if (!StartServiceW(service.Get(), 0, nullptr)) {
            if (GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) return false;
            throw WindowsError("启动驱动", GetLastError());
        }
        return true;
    }

    // 停止并删除。
    static void Uninstall() {
        ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
        if (!manager) throw WindowsError("打开服务管理器", GetLastError());

        ServiceHandle service(OpenServiceW(manager.Get(), kServiceName, SERVICE_STOP | DELETE));
        if (!service) throw WindowsError("打开驱动服务", GetLastError());

        // 这一步会调用驱动的 OnUnload。本来就没启动不算错误。
        SERVICE_STATUS status = {};
        if (!ControlService(service.Get(), SERVICE_CONTROL_STOP, &status) &&
            GetLastError() != ERROR_SERVICE_NOT_ACTIVE) {
            throw WindowsError("停止驱动", GetLastError());
        }
        if (!DeleteService(service.Get())) {
            throw WindowsError("删除驱动服务", GetLastError());
        }
    }

private:
    static constexpr wchar_t kServiceName[] = L"JakeBlue"; // 这里是 服务名

    // 自动关闭 SC_HANDLE 的小工具
    class ServiceHandle {
    public:
        explicit ServiceHandle(SC_HANDLE handle) : m_handle(handle) {}
        ~ServiceHandle() { if (m_handle) CloseServiceHandle(m_handle); }
        ServiceHandle(const ServiceHandle&) = delete;
        ServiceHandle& operator=(const ServiceHandle&) = delete;

        void Reset(SC_HANDLE handle) {
            if (m_handle) CloseServiceHandle(m_handle);
            m_handle = handle;
        }
        SC_HANDLE Get() const { return m_handle; }
        explicit operator bool() const { return m_handle != nullptr; }

    private:
        SC_HANDLE m_handle;
    };
};
