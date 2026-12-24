// ============================================================================
// NormalRequests.cpp —— 正常请求：打开、关闭、读、写
//
// 这个例子把驱动当成一个“留言板”：
//   WriteFile 写下一条消息（覆盖旧的），ReadFile 把它读回来。
// ============================================================================
#include "DriverState.h"
#include "Handlers.h"

// 用户态调用 CreateFile
NTSTATUS OnOpen(IoRequest& /*request*/) {   // 参数没用到，所以不写名字
    LOG("open");
    return STATUS_SUCCESS;
}

// 用户态调用 CloseHandle
NTSTATUS OnClose(IoRequest& /*request*/) {   // 参数没用到，所以不写名字
    LOG("close");
    return STATUS_SUCCESS;
}

// 用户态调用 WriteFile：用户的数据 -> 驱动
NTSTATUS OnWrite(IoRequest& request) {
    const ULONG length = request.WriteLength();

    if (length > Protocol::kMaxMessageBytes) {
        return STATUS_INVALID_BUFFER_SIZE;      // 太长，拒绝
    }

    AutoLock lock(g_state.lock);
    if (length > 0) {
        RtlCopyMemory(g_state.message, request.Buffer(), length);
    }   

    g_state.messageBytes = length;
    g_state.writeCount++;

    request.SetBytesReturned(length);
    LOG("write %lu bytes", length);
    return STATUS_SUCCESS;
}

// 用户态调用 ReadFile：驱动的数据 -> 用户
NTSTATUS OnRead(IoRequest& request) {
    AutoLock lock(g_state.lock);

    const ULONG length = g_state.messageBytes;
    if (request.ReadLength() < length) {
        return STATUS_BUFFER_TOO_SMALL;         // 用户的缓冲区装不下
    }
    if (length > 0) {
        RtlCopyMemory(request.Buffer(), g_state.message, length);
    }
    g_state.readCount++;

    request.SetBytesReturned(length);
    LOG("read %lu bytes", length);
    return STATUS_SUCCESS;
}
