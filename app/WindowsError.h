// ============================================================================
// WindowsError.h —— 把 Windows 错误码变成看得懂的异常
// ============================================================================
#pragma once
#include <windows.h>
#include <stdexcept>
#include <string>

class WindowsError : public std::runtime_error {
public:
    WindowsError(const std::string& action, DWORD code)
        : std::runtime_error(action + " 失败，错误码 " + std::to_string(code) + Hint(code)),
          m_code(code) {}

    DWORD Code() const { return m_code; }

private:
    static const char* Hint(DWORD code) {
        switch (code) {
            case ERROR_FILE_NOT_FOUND:         return "（找不到：驱动没有启动，或 .sys 文件不存在）";
            case ERROR_ACCESS_DENIED:          return "（拒绝访问：请用管理员身份运行）";
            case ERROR_INVALID_FUNCTION:       return "（驱动不认识这个命令）";
            case ERROR_BAD_LENGTH:
            case ERROR_INVALID_USER_BUFFER:    return "（驱动认为数据大小不对）";
            case ERROR_INSUFFICIENT_BUFFER:    return "（接收数据的缓冲区太小）";
            case ERROR_INVALID_IMAGE_HASH:     return "（驱动签名无效：请先开启测试签名模式，见 README）";
            case ERROR_SERVICE_DOES_NOT_EXIST: return "（驱动没有安装）";
            case ERROR_SERVICE_MARKED_FOR_DELETE:
                return "（驱动正在等待删除：关闭用到它的程序，或重启电脑）";
            default:                           return "";
        }
    }

    DWORD m_code;
};
