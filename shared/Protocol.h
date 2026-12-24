// ============================================================================
// Protocol.h —— 用户态和内核态共同遵守的“通信协议”
//
// 两边都 #include 这一个文件，所以设备名、命令码、数据结构永远是一致的。
// 想增加新的自定义请求，第一步就是改这里。
// ============================================================================
#pragma once

#ifdef _KERNEL_MODE          // 编译驱动时由 WDK 自动定义
#include <ntddk.h>
#else                        // 编译普通 exe 时
#include <windows.h>
#include <winioctl.h>
#endif

namespace Protocol {

// 协议版本。改动了下面的结构体或新增命令就加 1，用来发现“exe 和 sys 不是同一版”。
constexpr UINT32 kVersion = 2;

// 一条消息最多多少字节（ReadFile / WriteFile 使用）。
constexpr UINT32 kMaxMessageBytes = 0x1000;

// ---------------------------------------------------------------------------
// 名字：同一个设备，在两边的叫法不同
// ---------------------------------------------------------------------------
constexpr wchar_t kDeviceName[] = L"\\Device\\JakeIO";      // 内核里的真名
constexpr wchar_t kLinkName[]   = L"\\DosDevices\\JakeIO";  // 给用户态看的别名
constexpr wchar_t kUserPath[]   = L"\\\\.\\JakeIO";         // CreateFile 用的路径

// ---------------------------------------------------------------------------
// 自定义请求的命令码（IOCTL）
//
// CTL_CODE 把 4 个信息打包成一个 32 位整数：
//   设备类型 | 功能号 | 数据怎么传 | 需要什么权限
//
//   功能号          自己定义的命令从 0x800 开始，更小的留给微软。
//   METHOD_BUFFERED 系统替我们把数据在用户态和内核态之间复制，
//                   驱动不直接碰用户态指针，是最安全的方式。
// ---------------------------------------------------------------------------
constexpr ULONG MakeCommand(ULONG number) {
    return CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800 + number, METHOD_BUFFERED,
                    FILE_READ_DATA | FILE_WRITE_DATA);
}

constexpr ULONG kCmdAdd          = MakeCommand(0);  // 有输入，有输出
constexpr ULONG kCmdGetStatus    = MakeCommand(1);  // 无输入，有输出
constexpr ULONG kCmdSetLogging   = MakeCommand(2);  // 有输入，无输出
constexpr ULONG kCmdClearMessage = MakeCommand(3);  // 无输入，无输出
constexpr ULONG kCmdMult         = MakeCommand(4);  // 有输入，有输出

// ---------------------------------------------------------------------------
// 自定义请求携带的数据
//
// 规则：只用固定大小的类型（INT32 / UINT32 / INT64 ...），不要放指针，
//       也不要放 std::string、std::vector。
// ---------------------------------------------------------------------------
struct AddInput {
    INT32 a;
    INT32 b;
};

struct AddOutput {
    INT64 sum;
};

struct MultiplyInput
{
    INT32 a;
    INT32 b;
};

struct MultiplyOutput
{
    INT64 result;
};

struct StatusOutput {
    UINT32 protocolVersion;
    UINT32 readCount;       // 处理过多少次 ReadFile
    UINT32 writeCount;      // 处理过多少次 WriteFile
    UINT32 commandCount;    // 处理过多少次自定义请求
    UINT32 messageBytes;    // 当前保存的消息有多长
};

struct LoggingInput {
    UINT32 enabled;         // 0 = 关闭日志，非 0 = 打开日志
};

// 编译时检查大小：两边对结构体的理解一旦不同，直接编译失败。
static_assert(sizeof(AddInput) == 8, "AddInput size changed");
static_assert(sizeof(AddOutput) == 8, "AddOutput size changed");
static_assert(sizeof(MultiplyInput) == 8, "MultiplyInput size changed");
static_assert(sizeof(MultiplyOutput) == 8, "MultiplyOutput size changed");
static_assert(sizeof(StatusOutput) == 20, "StatusOutput size changed");
static_assert(sizeof(LoggingInput) == 4, "LoggingInput size changed");

}  // namespace Protocol
