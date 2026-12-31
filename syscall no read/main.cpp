#include "hooks.h"
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <tlhelp32.h>

extern "C" {
DWORD g_SsnNtOpenProcess;
DWORD g_SsnNtClose;
DWORD g_SsnNtDuplicateObject;
DWORD g_SsnNtQuerySystemInformation;
DWORD g_SsnNtAllocateVirtualMemory;
DWORD g_SsnNtFreeVirtualMemory;
DWORD g_SsnNtQueryInformationProcess;
}

static void* g_targetObject;

static void EnableSeDebugQuiet() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return;

    LUID luid{};
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    }

    CloseHandle(token);
}

static bool GetProcessName(DWORD pid, wchar_t* out, size_t outChars) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return false;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    bool found = false;

    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == pid) {
                wcsncpy_s(out, outChars, pe.szExeFile, _TRUNCATE);
                found = true;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }

    CloseHandle(snap);
    return found;
}

static bool OpenProcessForDup(HANDLE srcProcessPid, PHANDLE out) {
    CLIENT_ID cid{};
    cid.UniqueProcess = srcProcessPid;
    cid.UniqueThread = nullptr;

    OBJECT_ATTRIBUTES oa = { sizeof(oa), nullptr, nullptr, 0, nullptr, nullptr };

    static const ACCESS_MASK masks[] = {
        PROCESS_DUP_HANDLE,
        PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_ALL_ACCESS
    };

    for (ACCESS_MASK access : masks) {
        if (SysNtOpenProcess(out, access, &oa, &cid) >= 0)
            return true;
    }
    return false;
}

static DWORD ResolveSyscall(const char* name) {
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (!nt) return 0;

    PIMAGE_DOS_HEADER dos = reinterpret_cast<PIMAGE_DOS_HEADER>(nt);
    PIMAGE_NT_HEADERS64 nip = reinterpret_cast<PIMAGE_NT_HEADERS64>(
        reinterpret_cast<BYTE*>(nt) + dos->e_lfanew);
    PIMAGE_EXPORT_DIRECTORY exp = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(
        reinterpret_cast<BYTE*>(nt) +
        nip->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);

    DWORD* names = reinterpret_cast<DWORD*>(reinterpret_cast<BYTE*>(nt) + exp->AddressOfNames);
    WORD* ords = reinterpret_cast<WORD*>(reinterpret_cast<BYTE*>(nt) + exp->AddressOfNameOrdinals);
    DWORD* funcs = reinterpret_cast<DWORD*>(reinterpret_cast<BYTE*>(nt) + exp->AddressOfFunctions);

    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        if (strcmp(reinterpret_cast<char*>(reinterpret_cast<BYTE*>(nt) + names[i]), name)) continue;

        BYTE* code = reinterpret_cast<BYTE*>(nt) + funcs[ords[i]];
        if (code[0] == 0x4C && code[1] == 0x8B && code[2] == 0xD1) code += 3;
        if (code[0] == 0xB8) return *reinterpret_cast<DWORD*>(code + 1);
        if (code[0] == 0xE9) {
            INT offset = *reinterpret_cast<INT*>(code + 1);
            code = reinterpret_cast<BYTE*>(nt) + funcs[ords[i]] + 5 + offset;
            if (code[0] == 0x4C && code[1] == 0x8B && code[2] == 0xD1) code += 3;
            if (code[0] == 0xB8) return *reinterpret_cast<DWORD*>(code + 1);
        }
        return 0;
    }
    return 0;
}

static void ResolveAllSyscalls() {
    g_SsnNtOpenProcess = ResolveSyscall("NtOpenProcess");
    g_SsnNtClose = ResolveSyscall("NtClose");
    g_SsnNtDuplicateObject = ResolveSyscall("NtDuplicateObject");
    g_SsnNtQuerySystemInformation = ResolveSyscall("NtQuerySystemInformation");
    g_SsnNtAllocateVirtualMemory = ResolveSyscall("NtAllocateVirtualMemory");
    g_SsnNtFreeVirtualMemory = ResolveSyscall("NtFreeVirtualMemory");
    g_SsnNtQueryInformationProcess = ResolveSyscall("NtQueryInformationProcess");
}

static DWORD FindNotepad() {
    SIZE_T size = 0x100000;
    void* buffer = nullptr;

    if (SysNtAllocateVirtualMemory(reinterpret_cast<HANDLE>(static_cast<LONG_PTR>(-1)), &buffer, 0,
        &size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) < 0)
        return 0;

    ULONG ret;
    if (SysNtQuerySystemInformation(SystemProcessInformation, buffer, static_cast<ULONG>(size), &ret) < 0) {
        SysNtFreeVirtualMemory(reinterpret_cast<HANDLE>(static_cast<LONG_PTR>(-1)), &buffer, &size, MEM_RELEASE);
        return 0;
    }

    SYSTEM_PROCESS_INFO* cur = static_cast<SYSTEM_PROCESS_INFO*>(buffer);
    DWORD pid = 0;

    while (true) {
        if (cur->ImageName.Buffer && cur->ImageName.Length >= 16) {
            int len = cur->ImageName.Length / 2;
            wchar_t* p = cur->ImageName.Buffer + len;
            while (p > cur->ImageName.Buffer && p[-1] != L'\\') p--;
            if (_wcsicmp(p, L"notepad.exe") == 0) {
                pid = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(cur->UniqueProcessId));
                break;
            }
        }
        if (!cur->NextEntryOffset) break;
        cur = reinterpret_cast<SYSTEM_PROCESS_INFO*>(reinterpret_cast<BYTE*>(cur) + cur->NextEntryOffset);
    }

    SysNtFreeVirtualMemory(reinterpret_cast<HANDLE>(static_cast<LONG_PTR>(-1)), &buffer, &size, MEM_RELEASE);
    return pid;
}

static HANDLE_INFO_EX* QueryAllHandles(SIZE_T* outSize) {
    SIZE_T size = 0x200000;

    while (true) {
        void* buffer = nullptr;
        if (SysNtAllocateVirtualMemory(reinterpret_cast<HANDLE>(static_cast<LONG_PTR>(-1)), &buffer, 0,
            &size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) < 0)
            return nullptr;

        ULONG ret;
        NTSTATUS s = SysNtQuerySystemInformation(
            SystemExtendedHandleInformation, buffer, static_cast<ULONG>(size), &ret);
        if (s >= 0) {
            *outSize = size;
            return static_cast<HANDLE_INFO_EX*>(buffer);
        }

        SysNtFreeVirtualMemory(reinterpret_cast<HANDLE>(static_cast<LONG_PTR>(-1)), &buffer, &size, MEM_RELEASE);
        if (s != STATUS_INFO_LENGTH_MISMATCH) return nullptr;
        size *= 2;
    }
}

static USHORT FindProcessTypeIndex(DWORD selfPid) {
    HANDLE selfHandle;
    CLIENT_ID cid{};
    cid.UniqueProcess = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(selfPid));
    cid.UniqueThread = nullptr;

    OBJECT_ATTRIBUTES oa = { sizeof(oa), nullptr, nullptr, 0, nullptr, nullptr };

    if (SysNtOpenProcess(&selfHandle, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) < 0)
        return 7;

    SIZE_T bufferSize;
    HANDLE_INFO_EX* info = QueryAllHandles(&bufferSize);
    if (!info) {
        SysNtClose(selfHandle);
        return 7;
    }

    USHORT typeIndex = 7;
    for (ULONG_PTR i = 0; i < info->Count; i++) {
        if (reinterpret_cast<ULONG_PTR>(info->Handles[i].UniqueProcessId) == selfPid
            && info->Handles[i].HandleValue == selfHandle) {
            typeIndex = info->Handles[i].ObjectTypeIndex;
            break;
        }
    }

    PVOID base = info;
    SysNtFreeVirtualMemory(reinterpret_cast<HANDLE>(static_cast<LONG_PTR>(-1)), &base, &bufferSize, MEM_RELEASE);
    SysNtClose(selfHandle);
    return typeIndex;
}

static bool ResolveTargetObject(DWORD targetPid, DWORD selfPid) {
    SIZE_T bufferSize;
    HANDLE_INFO_EX* info = QueryAllHandles(&bufferSize);
    if (!info)
        return false;

    HANDLE probe;
    CLIENT_ID cid{};
    cid.UniqueProcess = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(targetPid));
    cid.UniqueThread = nullptr;
    OBJECT_ATTRIBUTES oa = { sizeof(oa), nullptr, nullptr, 0, nullptr, nullptr };

    if (SysNtOpenProcess(&probe, PROCESS_QUERY_LIMITED_INFORMATION, &oa, &cid) >= 0) {
        for (ULONG_PTR i = 0; i < info->Count; i++) {
            HANDLE_ENTRY_EX* e = &info->Handles[i];
            if (reinterpret_cast<ULONG_PTR>(e->UniqueProcessId) == selfPid
                && e->HandleValue == probe && e->Object) {
                g_targetObject = e->Object;
                break;
            }
        }
        SysNtClose(probe);
    }

    PVOID base = info;
    SysNtFreeVirtualMemory(reinterpret_cast<HANDLE>(static_cast<LONG_PTR>(-1)), &base, &bufferSize, MEM_RELEASE);
    return g_targetObject != nullptr;
}

static BOOL HandlePointsToTarget(HANDLE srcProcessPid, HANDLE handleValue, DWORD targetPid) {
    HANDLE srcHandle;
    if (!OpenProcessForDup(srcProcessPid, &srcHandle))
        return FALSE;

    HANDLE dupHandle;
    NTSTATUS s = SysNtDuplicateObject(srcHandle, handleValue,
        reinterpret_cast<HANDLE>(static_cast<LONG_PTR>(-1)), &dupHandle,
        PROCESS_QUERY_LIMITED_INFORMATION, 0, 0);

    if (s < 0) {
        s = SysNtDuplicateObject(srcHandle, handleValue,
            reinterpret_cast<HANDLE>(static_cast<LONG_PTR>(-1)), &dupHandle, 0, 0, 0);
    }

    SysNtClose(srcHandle);
    if (s < 0) return FALSE;

    PROCESS_BASIC_INFORMATION pbi{};
    ULONG ret;
    s = SysNtQueryInformationProcess(dupHandle, ProcessBasicInformation,
        &pbi, sizeof(pbi), &ret);

    SysNtClose(dupHandle);
    return (s >= 0 && pbi.UniqueProcessId == static_cast<ULONG_PTR>(targetPid));
}

static void CloseHandleInProcess(HANDLE srcProcessPid, HANDLE handleValue) {
    HANDLE srcHandle;
    if (!OpenProcessForDup(srcProcessPid, &srcHandle))
        return;

    const HANDLE self = reinterpret_cast<HANDLE>(static_cast<LONG_PTR>(-1));
    NTSTATUS s = SysNtDuplicateObject(srcHandle, handleValue, self, nullptr, 0, 0, DUPLICATE_CLOSE_SOURCE);
    if (s < 0) {
        SysNtDuplicateObject(srcHandle, handleValue, nullptr, nullptr, 0, 0, DUPLICATE_CLOSE_SOURCE);
    }

    SysNtClose(srcHandle);
}

static bool HasMemoryReadAccess(ULONG access) {
    constexpr ULONG kVmRead = 0x0010;
    constexpr ULONG kAllAccess = 0x001FFFFF;
    if ((access & kAllAccess) == kAllAccess)
        return true;
    if (access & kVmRead)
        return true;
    return false;
}

static bool IsNotepadHandle(HANDLE_ENTRY_EX* e, DWORD targetPid) {
    if (g_targetObject && e->Object != g_targetObject)
        return false;
    return HandlePointsToTarget(e->UniqueProcessId, e->HandleValue, targetPid) != FALSE;
}

int main() {
    ResolveAllSyscalls();

    if (!g_SsnNtOpenProcess || !g_SsnNtDuplicateObject || !g_SsnNtQuerySystemInformation) {
        printf("[-] Failed to resolve syscall numbers\n");
        return 1;
    }

    EnableSeDebugQuiet();

    DWORD targetPid = FindNotepad();
    if (!targetPid) {
        printf("[-] Notepad not found\n");
        return 1;
    }
    printf("[+] Protecting Notepad (PID: %lu)\n", targetPid);

    DWORD selfPid = GetCurrentProcessId();
    USHORT processTypeIndex = FindProcessTypeIndex(selfPid);
    printf("[+] Process type index: %hu\n", processTypeIndex);

    if (ResolveTargetObject(targetPid, selfPid))
        printf("[+] Target object 0x%p\n", g_targetObject);
    else
        printf("[!] Target object pendente (resolve no loop)\n");
    fflush(stdout);

    while (true) {
        if (!g_targetObject)
            ResolveTargetObject(targetPid, selfPid);

        SIZE_T bufferSize;
        HANDLE_INFO_EX* info = QueryAllHandles(&bufferSize);
        if (!info) {
            Sleep(50);
            continue;
        }

        for (ULONG_PTR i = 0; i < info->Count; i++) {
            HANDLE_ENTRY_EX* e = &info->Handles[i];

            if (e->ObjectTypeIndex != processTypeIndex) continue;
            if (reinterpret_cast<ULONG_PTR>(e->UniqueProcessId) == selfPid) continue;
            if (reinterpret_cast<ULONG_PTR>(e->UniqueProcessId) == targetPid) continue;
            if (!e->HandleValue) continue;

            const DWORD ownerPid = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(e->UniqueProcessId));
            if (ownerPid <= 4) continue;

            if (!IsNotepadHandle(e, targetPid))
                continue;
            if (!HasMemoryReadAccess(e->GrantedAccess))
                continue;

            wchar_t ownerName[MAX_PATH]{};
            GetProcessName(ownerPid, ownerName, MAX_PATH);

            printf("[+] Notepad handle 0x%p em %ls (PID %lu access 0x%lx)\n",
                reinterpret_cast<void*>(e->HandleValue),
                ownerName[0] ? ownerName : L"?",
                ownerPid,
                static_cast<unsigned long>(e->GrantedAccess));
            fflush(stdout);

            CloseHandleInProcess(e->UniqueProcessId, e->HandleValue);
        }

        PVOID base = info;
        SysNtFreeVirtualMemory(reinterpret_cast<HANDLE>(static_cast<LONG_PTR>(-1)), &base, &bufferSize, MEM_RELEASE);

        Sleep(50);
    }

    return 0;
}
