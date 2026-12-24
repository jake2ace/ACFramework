// ============================================================================
// DriverClient.h —— 用户态的通信类，你自己的程序主要就是用它
//
//   DriverClient driver;                    // 打开设备
//   driver.WriteMessage("你好");            // 正常请求
//   INT64 sum = driver.Add(1, 2);           // 自定义请求
//                                           // 离开作用域时自动关闭
//
// 任何一步失败都会抛出 WindowsError 异常。
// ============================================================================
#pragma once
#include <string>
#include "../shared/Protocol.h"
#include "WindowsError.h"

class DriverClient {
public:
    // CreateFile -> 驱动的 OnOpen
    DriverClient() {
        m_handle = CreateFileW(Protocol::kUserPath, GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (m_handle == INVALID_HANDLE_VALUE) {
            throw WindowsError("打开设备", GetLastError());
        }
    }

    // CloseHandle -> 驱动的 OnClose
    ~DriverClient() { CloseHandle(m_handle); }

    DriverClient(const DriverClient&) = delete;
    DriverClient& operator=(const DriverClient&) = delete;

    // ======================== 正常请求 ========================

    // WriteFile -> 驱动的 OnWrite
    void WriteMessage(const std::string& text) {
        DWORD written = 0;
        if (!WriteFile(m_handle, text.data(), static_cast<DWORD>(text.size()), &written, nullptr)) {
            throw WindowsError("写入消息", GetLastError());
        }
    }

    // ReadFile -> 驱动的 OnRead
    std::string ReadMessage() {
        std::string text(Protocol::kMaxMessageBytes, '\0');
        DWORD received = 0;
        if (!ReadFile(m_handle, &text[0], static_cast<DWORD>(text.size()), &received, nullptr)) {
            throw WindowsError("读取消息", GetLastError());
        }
        text.resize(received);   // 只保留真正读到的部分
        return text;
    }

    // ======================= 自定义请求 =======================

    // 有输入，有输出
    INT64 Add(INT32 a, INT32 b)
    {
        Protocol::AddInput input = {a, b};
        Protocol::AddOutput output = {};
        SendCommand("加法命令", Protocol::kCmdAdd, &input, sizeof(input), &output, sizeof(output));
        return output.sum;
    }

    INT64 Multiply(INT32 a, INT32 b)
    {
        Protocol::MultiplyInput input = { a,b };
        Protocol::MultiplyOutput output = {};
        SendCommand("乘法测试",
            Protocol::kCmdMult,
            &input, sizeof(Protocol::MultiplyInput),
            &output, sizeof(Protocol::MultiplyOutput)
        );
        return output.result;
    }

    // 无输入，有输出
    Protocol::StatusOutput GetStatus() {
        Protocol::StatusOutput output = {};
        SendCommand("查询状态命令", Protocol::kCmdGetStatus, nullptr, 0, &output, sizeof(output));
        return output;
    }

    // 有输入，无输出
    void SetLogging(bool enabled) {
        Protocol::LoggingInput input = {enabled ? 1u : 0u};
        SendCommand("日志开关命令", Protocol::kCmdSetLogging, &input, sizeof(input), nullptr, 0);
    }

    // 无输入，无输出
    void ClearMessage() {
        SendCommand("清空消息命令", Protocol::kCmdClearMessage, nullptr, 0, nullptr, 0);
    }

private:
    // 所有自定义请求最终都走这里：DeviceIoControl -> 驱动的 OnCommand
    void SendCommand(const char* name, DWORD code,
                     void* input, DWORD inputBytes,
                     void* output, DWORD outputBytes) {
        DWORD received = 0;
        if (!DeviceIoControl(m_handle, code, input, inputBytes, output, outputBytes,
                             &received, nullptr)) {
            throw WindowsError(name, GetLastError());
        }
        if (received != outputBytes) {
            throw std::runtime_error(std::string(name) + "：驱动返回的数据长度不对");
        }
    }

    HANDLE m_handle;
};
