// ============================================================================
// Handlers.h —— 每种请求对应一个处理函数
// ============================================================================
#pragma once
#include "IoRequest.h"

// 正常请求，实现在 NormalRequests.cpp
NTSTATUS OnOpen(IoRequest& request);     // 用户态 CreateFile
NTSTATUS OnClose(IoRequest& request);    // 用户态 CloseHandle
NTSTATUS OnRead(IoRequest& request);     // 用户态 ReadFile
NTSTATUS OnWrite(IoRequest& request);    // 用户态 WriteFile

// 自定义请求，实现在 CustomRequests.cpp
NTSTATUS OnCommand(IoRequest& request);  // 用户态 DeviceIoControl
