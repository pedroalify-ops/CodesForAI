#pragma once
#include <ntifs.h>

#ifndef PROCESS_UTILS_TAG
#define PROCESS_UTILS_TAG 'UtcP'
#endif

#ifndef SystemProcessInformation
#define SystemProcessInformation 5
#endif

typedef struct _SYSTEM_THREAD_INFORMATION {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG         WaitTime;
    PVOID         StartAddress;
    CLIENT_ID     ClientId;
    KPRIORITY     Priority;
    LONG          BasePriority;
    ULONG         ContextSwitches;
    ULONG         ThreadState;
    KWAIT_REASON  WaitReason;
} SYSTEM_THREAD_INFORMATION, *PSYSTEM_THREAD_INFORMATION;

typedef struct _SYSTEM_PROCESS_INFO {
    ULONG           NextEntryOffset;
    ULONG           NumberOfThreads;
    LARGE_INTEGER   WorkingSetPrivateSize;
    ULONG           HardFaultCount;
    ULONG           NumberOfThreadsHighWatermark;
    ULONGLONG       CycleTime;
    LARGE_INTEGER   CreateTime;
    LARGE_INTEGER   UserTime;
    LARGE_INTEGER   KernelTime;
    UNICODE_STRING  ImageName;
    KPRIORITY       BasePriority;
    HANDLE          UniqueProcessId;
    HANDLE          InheritedFromUniqueProcessId;
    ULONG           HandleCount;
    ULONG           SessionId;
    ULONG_PTR       UniqueProcessKey;
    SIZE_T          PeakVirtualSize;
    SIZE_T          VirtualSize;
    ULONG           PageFaultCount;
    SIZE_T          PeakWorkingSetSize;
    SIZE_T          WorkingSetSize;
    SIZE_T          QuotaPeakPagedPoolUsage;
    SIZE_T          QuotaPagedPoolUsage;
    SIZE_T          PeakQuotaNonPagedPoolUsage;
    SIZE_T          QuotaNonPagedPoolUsage;
    SIZE_T          PagefileUsage;
    SIZE_T          PeakPagefileUsage;
    SIZE_T          PrivatePageCount;
    LARGE_INTEGER   ReadOperationCount;
    LARGE_INTEGER   WriteOperationCount;
    LARGE_INTEGER   OtherOperationCount;
    LARGE_INTEGER   ReadTransferCount;
    LARGE_INTEGER   WriteTransferCount;
    LARGE_INTEGER   OtherTransferCount;
    SYSTEM_THREAD_INFORMATION Threads[1];
} SYSTEM_PROCESS_INFO, *PSYSTEM_PROCESS_INFO;

#if defined(__cplusplus)
extern "C" {
#endif
NTKERNELAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    IN ULONG SystemInformationClass,
    OUT PVOID SystemInformation,
    IN ULONG SystemInformationLength,
    OUT PULONG ReturnLength OPTIONAL);
#if defined(__cplusplus)
}
#endif

static inline PSYSTEM_PROCESS_INFO GetSystemProcessSnapshot(VOID)
{
    ULONG infoSize = 0;
    NTSTATUS status = ZwQuerySystemInformation(SystemProcessInformation, NULL, 0, &infoSize);
    PSYSTEM_PROCESS_INFO buffer = NULL;

    while (status == STATUS_INFO_LENGTH_MISMATCH)
    {
        if (buffer)
        {
            ExFreePoolWithTag(buffer, PROCESS_UTILS_TAG);
            buffer = NULL;
        }

        infoSize += 16384;
        buffer = (PSYSTEM_PROCESS_INFO)ExAllocatePool2(POOL_FLAG_PAGED, infoSize, PROCESS_UTILS_TAG);
        if (!buffer) return NULL;

        status = ZwQuerySystemInformation(SystemProcessInformation, buffer, infoSize, &infoSize);
    }

    if (!NT_SUCCESS(status) && buffer)
    {
        ExFreePoolWithTag(buffer, PROCESS_UTILS_TAG);
        buffer = NULL;
    }

    return buffer;
}

static inline NTSTATUS FindProcessIdByName(const WCHAR* ProcessName, ULONG* OutPid)
{
    if (!ProcessName || !OutPid) return STATUS_INVALID_PARAMETER;
    *OutPid = 0;

    PSYSTEM_PROCESS_INFO snapshot = GetSystemProcessSnapshot();
    if (!snapshot) return STATUS_INSUFFICIENT_RESOURCES;

    PSYSTEM_PROCESS_INFO current = snapshot;
    NTSTATUS status = STATUS_NOT_FOUND;

    while (current)
    {
        if (current->ImageName.Buffer && current->ImageName.Length > 0)
        {
            if (_wcsicmp(current->ImageName.Buffer, ProcessName) == 0)
            {
                *OutPid = HandleToULong(current->UniqueProcessId);
                status = STATUS_SUCCESS;
                break;
            }
        }

        if (current->NextEntryOffset == 0) break;
        current = (PSYSTEM_PROCESS_INFO)((PUCHAR)current + current->NextEntryOffset);
    }

    ExFreePoolWithTag(snapshot, PROCESS_UTILS_TAG);
    return status;
}

static inline NTSTATUS FindAllProcessIdsByName(
    const WCHAR* ProcessName,
    ULONG*       PidsBuffer,
    ULONG        MaxPids,
    ULONG*       OutCount)
{
    if (!ProcessName || !PidsBuffer || !MaxPids || !OutCount)
        return STATUS_INVALID_PARAMETER;

    *OutCount = 0;
    PSYSTEM_PROCESS_INFO snapshot = GetSystemProcessSnapshot();
    if (!snapshot) return STATUS_INSUFFICIENT_RESOURCES;

    PSYSTEM_PROCESS_INFO current = snapshot;
    ULONG found = 0;

    while (current && found < MaxPids)
    {
        if (current->ImageName.Buffer && current->ImageName.Length > 0)
        {
            if (_wcsicmp(current->ImageName.Buffer, ProcessName) == 0)
            {
                PidsBuffer[found++] = HandleToULong(current->UniqueProcessId);
            }
        }

        if (current->NextEntryOffset == 0) break;
        current = (PSYSTEM_PROCESS_INFO)((PUCHAR)current + current->NextEntryOffset);
    }

    ExFreePoolWithTag(snapshot, PROCESS_UTILS_TAG);
    *OutCount = found;
    return (found > 0) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

static inline NTSTATUS OpenProcessByPid(ULONG Pid, ACCESS_MASK DesiredAccess, PHANDLE ProcessHandle)
{
    if (!ProcessHandle || Pid == 0) return STATUS_INVALID_PARAMETER;

    CLIENT_ID clientId;
    clientId.UniqueProcess = (HANDLE)(ULONG_PTR)Pid;
    clientId.UniqueThread  = NULL;

    OBJECT_ATTRIBUTES objAttr;
    InitializeObjectAttributes(&objAttr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    return ZwOpenProcess(ProcessHandle, DesiredAccess, &objAttr, &clientId);
}

static inline NTSTATUS GetProcessObjectByPid(ULONG Pid, PEPROCESS* OutProcess)
{
    if (!OutProcess || Pid == 0) return STATUS_INVALID_PARAMETER;
    return PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)Pid, OutProcess);
}
