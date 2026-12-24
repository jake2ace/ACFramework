// ============================================================================
// IoRequest.h —— 把难读的 IRP 包装成好懂的 C++ 类
//
// IRP (I/O Request Packet) 是内核里的“快递包裹”：用户态每调用一次
// CreateFile / ReadFile / WriteFile / DeviceIoControl，系统就造一个 IRP
// 交给驱动。这个类负责拆包裹、检查大小、写回结果、签收。
// ============================================================================
#pragma once
#include <ntddk.h>

class IoRequest {
public:
    explicit IoRequest(PIRP irp)
        : m_irp(irp), m_stack(IoGetCurrentIrpStackLocation(irp)), m_bytesReturned(0) {}

    // 一个 IRP 只能处理一次，所以禁止复制。
    IoRequest(const IoRequest&) = delete;
    IoRequest& operator=(const IoRequest&) = delete;

    // 请求的类型：IRP_MJ_CREATE、IRP_MJ_READ、IRP_MJ_DEVICE_CONTROL ...
    UCHAR Type() const { return m_stack->MajorFunction; }

    // ---- 正常请求（ReadFile / WriteFile）使用 ----

    ULONG ReadLength() const { return m_stack->Parameters.Read.Length; }    // 用户想读多少
    ULONG WriteLength() const { return m_stack->Parameters.Write.Length; }  // 用户写了多少

    // 系统准备好的内核缓冲区。长度为 0 的请求里它可能是空指针。
    void* Buffer() const { return m_irp->AssociatedIrp.SystemBuffer; }

    // 告诉系统：有多少字节是有效的（用户态会从 ReadFile 等函数里拿到这个数）。
    void SetBytesReturned(ULONG bytes) { m_bytesReturned = bytes; }

    // ---- 自定义请求（DeviceIoControl）使用 ----

    ULONG CommandCode() const {
        return m_stack->Parameters.DeviceIoControl.IoControlCode;
    }

    // 取出用户传来的结构体。大小不对就返回错误，绝不越界读取。
    //
    // 注意：METHOD_BUFFERED 的输入和输出共用同一块缓冲区，
    // 所以这里一定要“复制出来”，否则写输出时会把输入覆盖掉。
    // 模板 适配多数据结构体
    template <typename T>
    NTSTATUS ReadInput(T& value) const {
        if (m_stack->Parameters.DeviceIoControl.InputBufferLength != sizeof(T)) 
        {
            return STATUS_INVALID_BUFFER_SIZE;
        }
        RtlCopyMemory(&value, Buffer(), sizeof(T));
        return STATUS_SUCCESS;
    }

    // 把结构体返回给用户。用户的缓冲区太小就返回错误，绝不越界写入。
    template <typename T>
    NTSTATUS WriteOutput(const T& value) {
        if (m_stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(T)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        RtlCopyMemory(Buffer(), &value, sizeof(T));
        m_bytesReturned = sizeof(T);
        return STATUS_SUCCESS;
    }

    // ---- 所有请求最后都要做的事 ----

    // “签收”：把结果交还给系统。每个 IRP 必须且只能调用一次，之后不能再碰它。
    NTSTATUS Complete(NTSTATUS status) {
        m_irp->IoStatus.Status = status;
        m_irp->IoStatus.Information = NT_SUCCESS(status) ? m_bytesReturned : 0;
        IoCompleteRequest(m_irp, IO_NO_INCREMENT);
        return status;
    }

private:
    PIRP m_irp;
    PIO_STACK_LOCATION m_stack;
    ULONG m_bytesReturned;
};
