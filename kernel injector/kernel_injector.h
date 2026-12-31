#pragma once
#include <ntifs.h>
#include "ssdt_resolver.h"
#include "process_utils.h"

#if defined(__cplusplus)
extern "C" {
#endif

NTKERNELAPI NTSTATUS NTAPI MmCopyVirtualMemory(
    PEPROCESS       SourceProcess,
    PVOID           SourceAddress,
    PEPROCESS       TargetProcess,
    PVOID           TargetAddress,
    SIZE_T          BufferSize,
    KPROCESSOR_MODE PreviousMode,
    PSIZE_T         ReturnSize);

NTSYSAPI NTSTATUS NTAPI ZwProtectVirtualMemory(
    IN     HANDLE  ProcessHandle,
    IN OUT PVOID*  BaseAddress,
    IN OUT PSIZE_T RegionSize,
    IN     ULONG   NewProtect,
    OUT    PULONG  OldProtect);

#if defined(__cplusplus)
}
#endif

typedef NTSTATUS (NTAPI *PFN_ZW_CREATE_THREAD_EX)(
    OUT PHANDLE            ThreadHandle,
    IN  ACCESS_MASK        DesiredAccess,
    IN  POBJECT_ATTRIBUTES ObjectAttributes  OPTIONAL,
    IN  HANDLE             ProcessHandle,
    IN  PVOID              StartRoutine,
    IN  PVOID              Argument          OPTIONAL,
    IN  ULONG              CreateFlags,
    IN  ULONG_PTR          ZeroBits,
    IN  ULONG_PTR          StackSize,
    IN  ULONG_PTR          MaximumStackSize,
    IN  PVOID              AttributeList     OPTIONAL);

static inline NTSTATUS KernelAllocateProcessMemory(
    HANDLE  ProcessHandle,
    SIZE_T  RegionSize,
    ULONG   AllocationType,
    ULONG   Protect,
    PVOID*  OutAddress)
{
    if (!ProcessHandle || !RegionSize || !OutAddress)
        return STATUS_INVALID_PARAMETER;

    *OutAddress = NULL;
    SIZE_T size = RegionSize;
    return ZwAllocateVirtualMemory(ProcessHandle, OutAddress, 0, &size, AllocationType, Protect);
}

static inline NTSTATUS KernelWriteProcessMemory(
    PEPROCESS   TargetProcess,
    PVOID       DestAddress,
    const VOID* SourceBuffer,
    SIZE_T      BufferSize,
    SIZE_T*     BytesCopied)
{
    if (!TargetProcess || !DestAddress || !SourceBuffer || !BufferSize)
        return STATUS_INVALID_PARAMETER;

    SIZE_T copied = 0;
    NTSTATUS status = MmCopyVirtualMemory(
        PsGetCurrentProcess(),
        (PVOID)SourceBuffer,
        TargetProcess,
        DestAddress,
        BufferSize,
        KernelMode,
        &copied);

    if (BytesCopied) *BytesCopied = copied;
    return status;
}

static inline NTSTATUS KernelProtectProcessMemory(
    HANDLE  ProcessHandle,
    PVOID   BaseAddress,
    SIZE_T  RegionSize,
    ULONG   NewProtect,
    PULONG  OldProtect)
{
    if (!ProcessHandle || !BaseAddress || !RegionSize)
        return STATUS_INVALID_PARAMETER;

    PVOID  addr = BaseAddress;
    SIZE_T size = RegionSize;
    ULONG  oldP = 0;

    NTSTATUS status = ZwProtectVirtualMemory(ProcessHandle, &addr, &size, NewProtect, &oldP);
    if (OldProtect) *OldProtect = oldP;
    return status;
}

static inline NTSTATUS KernelFreeProcessMemory(
    HANDLE ProcessHandle,
    PVOID  BaseAddress,
    SIZE_T RegionSize,
    ULONG  FreeType)
{
    if (!ProcessHandle || !BaseAddress) return STATUS_INVALID_PARAMETER;

    PVOID  addr = BaseAddress;
    SIZE_T size = (FreeType == MEM_RELEASE) ? 0 : RegionSize;
    return ZwFreeVirtualMemory(ProcessHandle, &addr, &size, FreeType);
}

static inline NTSTATUS KernelCreateRemoteThread(
    HANDLE ProcessHandle,
    PVOID  StartRoutine,
    PVOID  Argument,
    PHANDLE OutThreadHandle)
{
    if (!ProcessHandle || !StartRoutine)
        return STATUS_INVALID_PARAMETER;

    PVOID pCreateThread = NULL;
    UNICODE_STRING funcName;

    RtlInitUnicodeString(&funcName, L"ZwCreateThreadEx");
    pCreateThread = MmGetSystemRoutineAddress(&funcName);

    if (!pCreateThread)
    {
        pCreateThread = GetFunctionAddressFromSSDT("NtCreateThreadEx");
    }

    if (!pCreateThread)
        return STATUS_PROCEDURE_NOT_FOUND;

    HANDLE hThread = NULL;
    NTSTATUS status = ((PFN_ZW_CREATE_THREAD_EX)(ULONG_PTR)pCreateThread)(
        &hThread, THREAD_ALL_ACCESS, NULL, ProcessHandle,
        StartRoutine, Argument, 0, 0, 0, 0, NULL);

    if (NT_SUCCESS(status))
    {
        if (OutThreadHandle)
        {
            *OutThreadHandle = hThread;
        }
        else
        {
            ZwClose(hThread);
        }
    }

    return status;
}

static inline NTSTATUS KernelInjectMemory(
    HANDLE      ProcessHandle,
    const VOID* PayloadBuffer,
    SIZE_T      PayloadSize,
    ULONG       FinalProtect,
    PVOID*      OutAllocatedAddress)
{
    if (!ProcessHandle || !PayloadBuffer || !PayloadSize || !OutAllocatedAddress)
        return STATUS_INVALID_PARAMETER;

    *OutAllocatedAddress = NULL;
    PVOID remoteBuffer = NULL;

    NTSTATUS status = KernelAllocateProcessMemory(
        ProcessHandle, PayloadSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE, &remoteBuffer);
    if (!NT_SUCCESS(status)) return status;

    PEPROCESS targetProcess = NULL;
    status = ObReferenceObjectByHandle(
        ProcessHandle, PROCESS_ALL_ACCESS, *PsProcessType, KernelMode, (PVOID*)&targetProcess, NULL);
    if (!NT_SUCCESS(status))
    {
        KernelFreeProcessMemory(ProcessHandle, remoteBuffer, 0, MEM_RELEASE);
        return status;
    }

    KAPC_STATE apcState;
    KeStackAttachProcess(targetProcess, &apcState);
    {
        status = KernelWriteProcessMemory(targetProcess, remoteBuffer, PayloadBuffer, PayloadSize, NULL);
        if (NT_SUCCESS(status) && FinalProtect != PAGE_EXECUTE_READWRITE)
        {
            KernelProtectProcessMemory(ProcessHandle, remoteBuffer, PayloadSize, FinalProtect, NULL);
        }
    }
    KeUnstackDetachProcess(&apcState);
    ObDereferenceObject(targetProcess);

    if (!NT_SUCCESS(status))
    {
        KernelFreeProcessMemory(ProcessHandle, remoteBuffer, 0, MEM_RELEASE);
        return status;
    }

    *OutAllocatedAddress = remoteBuffer;
    return STATUS_SUCCESS;
}

static inline NTSTATUS KernelInjectAndExecute(
    HANDLE      ProcessHandle,
    const VOID* PayloadBuffer,
    SIZE_T      PayloadSize,
    PVOID       Parameter,
    PHANDLE     OutThreadHandle)
{
    PVOID remoteCode = NULL;
    NTSTATUS status = KernelInjectMemory(
        ProcessHandle, PayloadBuffer, PayloadSize, PAGE_EXECUTE_READ, &remoteCode);

    if (!NT_SUCCESS(status)) return status;

    return KernelCreateRemoteThread(ProcessHandle, remoteCode, Parameter, OutThreadHandle);
}

static inline NTSTATUS KernelInjectByPid(
    ULONG       TargetPid,
    const VOID* PayloadBuffer,
    SIZE_T      PayloadSize,
    PVOID       Parameter,
    PHANDLE     OutThreadHandle)
{
    if (TargetPid == 0 || !PayloadBuffer || !PayloadSize)
        return STATUS_INVALID_PARAMETER;

    HANDLE hProcess = NULL;
    NTSTATUS status = OpenProcessByPid(TargetPid, PROCESS_ALL_ACCESS, &hProcess);
    if (!NT_SUCCESS(status)) return status;

    status = KernelInjectAndExecute(hProcess, PayloadBuffer, PayloadSize, Parameter, OutThreadHandle);
    ZwClose(hProcess);
    return status;
}
