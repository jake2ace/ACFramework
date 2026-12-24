// ============================================================================
// DriverState.h —— 驱动的全局数据、锁、日志
// ============================================================================
#pragma once
#include <ntddk.h>
#include "../shared/Protocol.h"

// 驱动运行期间要记住的所有东西。
// 内核里不会自动运行全局对象的构造函数，所以这里只放普通数据，
// 初始化工作在 DriverEntry 里手动完成。
struct DriverState {
    FAST_MUTEX lock;                             // 保护下面的数据
    UCHAR message[Protocol::kMaxMessageBytes];   // WriteFile 存进来的消息
    ULONG messageBytes;
    ULONG readCount;
    ULONG writeCount;
    ULONG commandCount;

    volatile LONG loggingEnabled;                // 单个整数，不需要加锁
};

extern DriverState g_state;   // 真正的定义在 Driver.cpp

// 自动锁：构造时加锁，离开大括号时自动解锁，不会忘记。
// 多个程序可能同时访问驱动，所以读写 g_state 之前都要先加锁。
class AutoLock {
public:
    explicit AutoLock(FAST_MUTEX& mutex) : m_mutex(mutex) { ExAcquireFastMutex(&m_mutex); }
    ~AutoLock() { ExReleaseFastMutex(&m_mutex); }
    AutoLock(const AutoLock&) = delete;
    AutoLock& operator=(const AutoLock&) = delete;

private:
    FAST_MUTEX& m_mutex;
};

// 内核日志，用 DebugView 或 WinDbg 查看。
#define LOG(format, ...)                                                       \
    do {                                                                       \
        if (g_state.loggingEnabled) {                                          \
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,                \
                       "[JAKE BLUE TEAM] " format "\n", ##__VA_ARGS__);           \
        }                                                                      \
    } while (0)
