#pragma once
#include <windows.h>
#include <winternl.h>

#ifndef STATUS_NOT_IMPLEMENTED
#define STATUS_NOT_IMPLEMENTED ((NTSTATUS)0xC0000002L)
#endif

namespace DirectSyscall {

    struct SyscallInfo {
        WORD numeroSyscall;
        PVOID enderecoPSyscall;
    };

    inline SyscallInfo g_NtAllocateVirtualMemory = {0, nullptr};
    inline SyscallInfo g_NtProtectVirtualMemory = {0, nullptr};
    inline SyscallInfo g_NtWriteVirtualMemory = {0, nullptr};
    inline SyscallInfo g_NtCreateThreadEx = {0, nullptr};
    inline SyscallInfo g_NtQueryInformationProcess = {0, nullptr};

    inline WORD ExtractSyscallNumber(PVOID address) {
        if (!address) return 0;

        BYTE* bytes = (BYTE*)address;
        if (bytes[0] == 0x4C && bytes[1] == 0x8B && bytes[2] == 0xD1 && bytes[3] == 0xB8) {
            return *(WORD*)(bytes + 4);
        }

        return 0;
    }

    inline bool Initialize() {
        HMODULE ntdll = GetModuleHandleA("ntdll.dll");
        if (!ntdll) return false;

        PVOID addr = nullptr;

        addr = GetProcAddress(ntdll, "NtAllocateVirtualMemory");
        if (addr) {
            g_NtAllocateVirtualMemory.numeroSyscall = ExtractSyscallNumber(addr);
            g_NtAllocateVirtualMemory.enderecoPSyscall = addr;
        }

        addr = GetProcAddress(ntdll, "NtProtectVirtualMemory");
        if (addr) {
            g_NtProtectVirtualMemory.numeroSyscall = ExtraiNumeroSyscall(addr);
            g_NtProtectVirtualMemory.enderecoPSyscall = addr;
        }

        addr = GetProcAddress(ntdll, "NtWriteVirtualMemory");
        if (addr) {
            g_NtWriteVirtualMemory.numeroSyscall = ExtraiNumeroSyscall(addr);
            g_NtWriteVirtualMemory.enderecoPSyscall = addr;
        }

        addr = GetProcAddress(ntdll, "NtCreateThreadEx");
        if (addr) {
            g_NtCreateThreadEx.numeroSyscall = ExtraiNumeroSyscall(addr);
            g_NtCreateThreadEx.enderecoPSyscall = addr;
        }

        return true;
    }

    inline NTSTATUS NtAllocateVirtualMemory(
        HANDLE ProcessHandle,
        PVOID* BaseAddress,
        ULONG_PTR ZeroBits,
        PSIZE_T RegionSize,
        ULONG AllocationType,
        ULONG Protect
    ) {
        typedef NTSTATUS(NTAPI* pNtAllocateVirtualMemory)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
        auto func = (pNtAllocateVirtualMemory)g_NtAllocateVirtualMemory.enderecoPSyscall;
        if (func) return func(ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect);
        return STATUS_NOT_IMPLEMENTED;
    }

    inline NTSTATUS NtWriteVirtualMemory(
        HANDLE ProcessHandle,
        PVOID BaseAddress,
        PVOID Buffer,
        SIZE_T NumberOfBytesToWrite,
        PSIZE_T NumberOfBytesWritten
    ) {
        typedef NTSTATUS(NTAPI* pNtWriteVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
        auto func = (pNtWriteVirtualMemory)g_NtWriteVirtualMemory.enderecoPSyscall;
        if (func) return func(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToWrite, NumberOfBytesWritten);
        return STATUS_NOT_IMPLEMENTED;
    }

    inline NTSTATUS NtCreateThreadEx(
        PHANDLE ThreadHandle,
        ACCESS_MASK DesiredAccess,
        POBJECT_ATTRIBUTES ObjectAttributes,
        HANDLE ProcessHandle,
        PVOID StartRoutine,
        PVOID Argument,
        ULONG CreateFlags,
        SIZE_T ZeroBits,
        SIZE_T StackSize,
        SIZE_T MaximumStackSize,
        PVOID AttributeList
    ) {
        typedef NTSTATUS(NTAPI* pNtCreateThreadEx)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
        auto func = (pNtCreateThreadEx)g_NtCreateThreadEx.enderecoPSyscall;
        if (func) return func(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle, StartRoutine, Argument, CreateFlags, ZeroBits, StackSize, MaximumStackSize, AttributeList);
        return STATUS_NOT_IMPLEMENTED;
    }

    inline bool InjetaThreadDireto(HANDLE hProcess, LPVOID endereco, LPVOID parametro) {
        HANDLE hThread = nullptr;

        NTSTATUS status = NtCreateThreadEx(
            &hThread, THREAD_ALL_ACCESS, nullptr, hProcess,
            endereco, parametro, 0, 0, 0, 0, nullptr
        );

        if (hThread && status >= 0) {
            CloseHandle(hThread);
            return true;
        }
        return false;
    }

    inline bool EscondeThreadDoDebugger() {
        typedef NTSTATUS(NTAPI* pNtSetInformationThread)(HANDLE, THREADINFOCLASS, PVOID, ULONG);

        HMODULE ntdll = GetModuleHandleA("ntdll.dll");
        if (!ntdll) return false;

        auto NtSetInfoThread = (pNtSetInformationThread)GetProcAddress(ntdll, "NtSetInformationThread");
        if (!NtSetInfoThread) return false;

        ULONG hide = 1;
        NTSTATUS status = NtSetInfoThread(GetCurrentThread(), (THREADINFOCLASS)0x11, &hide, sizeof(hide));
        return status >= 0;
    }
}
