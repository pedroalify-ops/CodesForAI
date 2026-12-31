#pragma once
#include <ntddk.h>
#include <windef.h>

#define IMAGE_DOS_SIGNATURE 0x5A4D 
#define IMAGE_NT_SIGNATURE 0x00004550 

extern "C" NTSTATUS NTAPI ZwQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);
extern "C" NTSTATUS NTAPI MmCopyVirtualMemory(PEPROCESS, PVOID, PEPROCESS, PVOID, SIZE_T, KPROCESSOR_MODE, PSIZE_T);

typedef struct _MANUAL_MAP_DATA {
    PVOID ImageBase;
    PIMAGE_NT_HEADERS NtHeaders;
    PVOID LoadLibraryA;
    PVOID GetProcAddress;
} MANUAL_MAP_DATA, * PMANUAL_MAP_DATA;

void DriverUnload(PDRIVER_OBJECT DriverObject);
NTSTATUS FindProcessAndThreadByName(PCWSTR processName, PHANDLE pPid, PETHREAD* pThread);
NTSTATUS ManualMapDriver(HANDLE targetPid, PETHREAD pThread, PVOID pDllData);