#pragma once

#include <windows.h>
#include <winternl.h>
#include "xor.hpp"

namespace ProcessHide
{
    typedef NTSTATUS(NTAPI* pfnNtSetInformationProcess)(HANDLE, ULONG, PVOID, ULONG);

    inline bool Hide()
    {
        HMODULE hNtdll = GetModuleHandleA(XorStr("ntdll.dll"));
        if (!hNtdll) return false;

        auto NtSetInformationProcess = (pfnNtSetInformationProcess)GetProcAddress(hNtdll, XorStr("NtSetInformationProcess"));
        if (!NtSetInformationProcess) return false;

        ULONG value = 1;
        return NT_SUCCESS(NtSetInformationProcess(GetCurrentProcess(), 0x1D, &value, sizeof(ULONG)));
    }

    inline bool Unhide()
    {
        HMODULE hNtdll = GetModuleHandleA(XorStr("ntdll.dll"));
        if (!hNtdll) return false;

        auto NtSetInformationProcess = (pfnNtSetInformationProcess)GetProcAddress(hNtdll, XorStr("NtSetInformationProcess"));
        if (!NtSetInformationProcess) return false;

        ULONG value = 0;
        return NT_SUCCESS(NtSetInformationProcess(GetCurrentProcess(), 0x1D, &value, sizeof(ULONG)));
    }
}
