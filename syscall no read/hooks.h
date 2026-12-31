#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>

#define SystemProcessInformation          5
#define SystemExtendedHandleInformation   64
#define ProcessBasicInformation           0
#define DUPLICATE_CLOSE_SOURCE            0x00000001
#define STATUS_INFO_LENGTH_MISMATCH       0xC0000004

#ifndef NT_SUCCESS
#define NT_SUCCESS(x) ((x) >= 0)
#endif
#ifndef PROCESS_DUP_HANDLE
#define PROCESS_DUP_HANDLE 0x0040
#endif
#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif

typedef struct _SYSTEM_PROCESS_INFO {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER Reserved08;
    LARGE_INTEGER Reserved10;
    LARGE_INTEGER Reserved18;
    LARGE_INTEGER Reserved20;
    LARGE_INTEGER Reserved28;
    LARGE_INTEGER Reserved30;
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR Reserved38;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T Reserved40;
    SIZE_T Reserved48;
    SIZE_T Reserved50;
    SIZE_T Reserved58;
    SIZE_T Reserved60;
} SYSTEM_PROCESS_INFO;

typedef struct _HANDLE_ENTRY_EX {
    void* Object;
    HANDLE UniqueProcessId;
    HANDLE HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} HANDLE_ENTRY_EX;

typedef struct _HANDLE_INFO_EX {
    ULONG_PTR Count;
    ULONG_PTR Reserved;
    HANDLE_ENTRY_EX Handles[1];
} HANDLE_INFO_EX;

#ifdef __cplusplus
extern "C" {
#endif

NTSTATUS SysNtOpenProcess(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, CLIENT_ID*);
NTSTATUS SysNtClose(HANDLE);
NTSTATUS SysNtDuplicateObject(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
NTSTATUS SysNtQuerySystemInformation(ULONG, void*, ULONG, ULONG*);
NTSTATUS SysNtAllocateVirtualMemory(HANDLE, void**, ULONG_PTR, SIZE_T*, ULONG, ULONG);
NTSTATUS SysNtFreeVirtualMemory(HANDLE, void**, SIZE_T*, ULONG);
NTSTATUS SysNtQueryInformationProcess(HANDLE, ULONG, void*, ULONG, ULONG*);

#ifdef __cplusplus
}
#endif
