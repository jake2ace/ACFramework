// ============================================================================
// main.cpp —— 演示程序
//
//   IoApp install     安装并启动驱动（IoDriver.sys 要和 IoApp.exe 放在一起）
//   IoApp demo        演示所有请求
//   IoApp uninstall   停止并删除驱动
// ============================================================================
#include <iostream>
#include <iterator>
#include "DriverClient.h"
#include "DriverService.h"

// IoApp.exe 所在的文件夹
static std::filesystem::path ExeFolder() {
    wchar_t path[32768] = {};
    GetModuleFileNameW(nullptr, path, static_cast<DWORD>(std::size(path)));
    return std::filesystem::path(path).parent_path();
}

static void RunDemo() {
    DriverClient driver;
    std::cout << "[打开] 已连接到驱动\n";

    Protocol::StatusOutput status = driver.GetStatus();
    if (status.protocolVersion != Protocol::kVersion) {
        throw std::runtime_error("exe 和 sys 的协议版本不同，请重新编译并重新安装驱动");
    }

    std::cout << "\n===== 正常请求 =====\n";
    driver.WriteMessage("你好，内核！");
    std::cout << "[写] 已发送：你好，内核！\n";
    std::cout << "[读] 驱动返回：" << driver.ReadMessage() << "\n";

    std::cout << "\n===== 自定义请求 =====\n";
    std::cout << "[有输入，有输出] 100 + 23 = " << driver.Add(100, 23) << "\n";
    std::cout << "[有输入，有输出] 100000 * 100000 = " << driver.Multiply(100000, 100000) << "\n";

    status = driver.GetStatus();
    std::cout << "[无输入，有输出] 读 " << status.readCount << " 次，写 " << status.writeCount
              << " 次，命令 " << status.commandCount << " 次，消息 "
              << status.messageBytes << " 字节\n";

    driver.SetLogging(true);
    std::cout << "[有输入，无输出] 已打开内核日志\n";

    driver.ClearMessage();
    std::cout << "[无输入，无输出] 已清空，现在消息长度 = " << driver.ReadMessage().size() << "\n";

    std::cout << "\n===== 故意出错 =====\n";
    try {
        driver.WriteMessage(std::string(Protocol::kMaxMessageBytes + 1, 'x'));
        std::cout << "不应该走到这里！\n";
    } catch (const WindowsError& error) {
        std::cout << "[消息太长] 驱动正确地拒绝了：" << error.what() << "\n";
    }
}

int wmain(int argc, wchar_t* argv[]) {
    SetConsoleOutputCP(CP_UTF8);   // 让控制台正确显示中文
    const std::wstring command = (argc == 2) ? argv[1] : L"";

    try {
        if (command == L"install") {
            const bool started = DriverService::Install(ExeFolder() / L"IoDriver.sys");
            std::cout << (started ? "驱动已启动\n"
                                  : "驱动已经在运行。要换成新版本，请先 uninstall 再 install\n");
        } else if (command == L"demo") {
            RunDemo();
        } else if (command == L"uninstall") {
            DriverService::Uninstall();
            std::cout << "驱动已停止并删除\n";
        } else {
            std::cout << "用法：IoApp install | demo | uninstall\n";
            return 1;
        }
    } catch (const std::exception& error) {
        std::cout << "错误：" << error.what() << "\n";
        return 1;
    }
    return 0;
}
