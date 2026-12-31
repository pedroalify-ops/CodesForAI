#pragma once

#ifdef _WIN32

#include <Windows.h>

#include <cstdint>

struct NtDirectTable {
    std::uint32_t openProcess{};
    std::uint32_t allocateVirtualMemory{};
    std::uint32_t writeVirtualMemory{};
    std::uint32_t protectVirtualMemory{};
    std::uint32_t createThreadEx{};
    std::uint32_t waitForSingleObject{};
    std::uint32_t close{};
};

bool NtDirectInit(NtDirectTable& out);
void NtDirectShutdown();

NTSTATUS NtDirectOpenProcess(PHANDLE processHandle, ACCESS_MASK access, PVOID objectAttributes, PVOID clientId);
NTSTATUS NtDirectAllocateVirtualMemory(
    HANDLE processHandle,
    PVOID* baseAddress,
    ULONG_PTR zeroBits,
    PSIZE_T regionSize,
    ULONG allocationType,
    ULONG protect);
NTSTATUS NtDirectWriteVirtualMemory(
    HANDLE processHandle,
    PVOID baseAddress,
    PVOID buffer,
    SIZE_T bytes,
    PSIZE_T written);
NTSTATUS NtDirectProtectVirtualMemory(
    HANDLE processHandle,
    PVOID* baseAddress,
    PSIZE_T regionSize,
    ULONG newProtect,
    PULONG oldProtect);
NTSTATUS NtDirectCreateThreadEx(
    PHANDLE threadHandle,
    ACCESS_MASK desiredAccess,
    PVOID objectAttributes,
    HANDLE processHandle,
    PVOID startRoutine,
    PVOID argument,
    ULONG createFlags,
    SIZE_T zeroBits,
    SIZE_T stackSize,
    SIZE_T maximumStackSize,
    PVOID attributeList);
NTSTATUS NtDirectWaitForSingleObject(HANDLE handle, BOOLEAN alertable, PLARGE_INTEGER timeout);
NTSTATUS NtDirectClose(HANDLE handle);

#endif
