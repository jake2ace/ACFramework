// ============================================================================
// CustomRequests.cpp —— 自定义请求（DeviceIoControl）
//
// 每个命令一个函数，套路都一样：
//   1. ReadInput   取出输入（没有输入就跳过）
//   2. 干活
//   3. WriteOutput 返回输出（没有输出就 return STATUS_SUCCESS）
// ============================================================================
#include "DriverState.h"
#include "Handlers.h"

// 有输入，有输出：两个数相加
static NTSTATUS OnAdd(IoRequest& request) {
    Protocol::AddInput input = {};
    NTSTATUS status = request.ReadInput(input);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    Protocol::AddOutput output = {};
    output.sum = static_cast<INT64>(input.a) + input.b;   // 用 64 位相加，不会溢出
    LOG("add %d + %d", input.a, input.b);

    return request.WriteOutput(output);
}

static NTSTATUS OnMultiple(IoRequest& request)
{
    Protocol::MultiplyInput input = {};
    NTSTATUS status = request.ReadInput(input);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    Protocol::MultiplyOutput result = {};
    result.result = static_cast<INT64>(input.a) * static_cast<INT64>(input.b);
    LOG("multiply %d * %d", input.a, input.b);
    return request.WriteOutput(result);
}




// 无输入，有输出：查询驱动状态
static NTSTATUS OnGetStatus(IoRequest& request) {
    Protocol::StatusOutput output = {};
    {
        AutoLock lock(g_state.lock);
        output.protocolVersion = Protocol::kVersion;
        output.readCount       = g_state.readCount;
        output.writeCount      = g_state.writeCount;
        output.commandCount    = g_state.commandCount;
        output.messageBytes    = g_state.messageBytes;
    }   // 到这里自动解锁

    return request.WriteOutput(output);
}

// 有输入，无输出：开关内核日志
static NTSTATUS OnSetLogging(IoRequest& request) {
    Protocol::LoggingInput input = {};
    NTSTATUS status = request.ReadInput(input);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    InterlockedExchange(&g_state.loggingEnabled, input.enabled ? 1 : 0);
    LOG("logging enabled");   // 如果刚刚关掉了日志，这一句不会输出
    return STATUS_SUCCESS;
}

// 无输入，无输出：清空留言板
static NTSTATUS OnClearMessage() {
    AutoLock lock(g_state.lock);
    RtlZeroMemory(g_state.message, sizeof(g_state.message));
    g_state.messageBytes = 0;
    LOG("message cleared");
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// 按命令码分给上面的函数。新增命令时，在 switch 里加一行。
// ---------------------------------------------------------------------------
NTSTATUS OnCommand(IoRequest& request) {
    {
        AutoLock lock(g_state.lock);
        g_state.commandCount++;
    }

    //这个大括号是为了 防止下面的 OnGetStatus 里面 再次加锁出现死锁

    switch (request.CommandCode()) {
        case Protocol::kCmdAdd:          return OnAdd(request);
        case Protocol::kCmdGetStatus:    return OnGetStatus(request);
        case Protocol::kCmdSetLogging:   return OnSetLogging(request);
        case Protocol::kCmdClearMessage: return OnClearMessage();
        case Protocol::kCmdMult:         return OnMultiple(request);

        default:
            LOG("unknown command: 0x%08lX", request.CommandCode());
            return STATUS_INVALID_DEVICE_REQUEST;
    }
}
