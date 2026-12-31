#include "module.hpp"

#include <winternl.h>
#include <cwchar>

namespace {

constexpr ULONG kOffLoad = 0x0;
constexpr ULONG kOffMemory = 0x10;
constexpr ULONG kOffInit = 0x20;
constexpr ULONG kOffBase = 0x30;
constexpr ULONG kOffFullPath = 0x48;
constexpr ULONG kOffShortName = 0x58;
constexpr ULONG kOffHash = 0x70;

struct Ustr {
    USHORT Length;
    USHORT MaximumLength;
    wchar_t* Buffer;
};

using PebLockFn = VOID(NTAPI*)();

bool MatchName(const wchar_t* haystack, const wchar_t* needle) {
    if (!haystack || !needle) {
        return false;
    }
    if (_wcsicmp(haystack, needle) == 0) {
        return true;
    }
    return wcsstr(haystack, needle) != nullptr;
}

bool ReadName(HANDLE process, ULONG_PTR rowRemote, ULONG fieldOffset, wchar_t* out, size_t outCount) {
    Ustr us{};
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(rowRemote + fieldOffset), &us, sizeof(us), nullptr)) {
        return false;
    }
    if (!us.Buffer || us.Length == 0 || outCount < 2) {
        return false;
    }
    const SIZE_T n = min(static_cast<SIZE_T>(us.Length), (outCount - 1) * sizeof(wchar_t));
    SIZE_T got = 0;
    if (!ReadProcessMemory(process, us.Buffer, out, n, &got)) {
        return false;
    }
    out[got / sizeof(wchar_t)] = L'\0';
    return true;
}

bool RowMatchesRemote(HANDLE process, ULONG_PTR rowRemote, const wchar_t* name) {
    wchar_t shortName[260]{};
    wchar_t fullPath[520]{};
    ReadName(process, rowRemote, kOffShortName, shortName, 260);
    ReadName(process, rowRemote, kOffFullPath, fullPath, 520);
    return MatchName(shortName, name) || MatchName(fullPath, name);
}

bool UnlinkRemoteList(HANDLE process, ULONG_PTR linkRemote) {
    LIST_ENTRY link{};
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(linkRemote), &link, sizeof(link), nullptr)) {
        return false;
    }
    if (!link.Flink || !link.Blink) {
        return false;
    }
    const ULONG_PTR flink = reinterpret_cast<ULONG_PTR>(link.Flink);
    const ULONG_PTR blink = reinterpret_cast<ULONG_PTR>(link.Blink);
    if (flink == linkRemote) {
        return false;
    }
    if (!WriteProcessMemory(process, reinterpret_cast<LPVOID>(blink), &link.Flink, sizeof(link.Flink), nullptr)) {
        return false;
    }
    if (!WriteProcessMemory(process, reinterpret_cast<LPVOID>(flink + 8), &link.Blink, sizeof(link.Blink), nullptr)) {
        return false;
    }
    return true;
}

bool CleanRemote(HANDLE process, const wchar_t* name) {
    PROCESS_BASIC_INFORMATION pbi{};
    ULONG ret = 0;
    const auto ntQuery = reinterpret_cast<NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG)>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (!ntQuery || ntQuery(process, ProcessBasicInformation, &pbi, sizeof(pbi), &ret) < 0) {
        return false;
    }

    PEB peb{};
    if (!ReadProcessMemory(process, pbi.PebBaseAddress, &peb, sizeof(peb), nullptr) || !peb.Ldr) {
        return false;
    }

    const ULONG_PTR ldrRemote = reinterpret_cast<ULONG_PTR>(peb.Ldr);
    const ULONG_PTR headRemote = ldrRemote + 0x20;

    LIST_ENTRY head{};
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(headRemote), &head, sizeof(head), nullptr)) {
        return false;
    }

    ULONG_PTR linkRemote = reinterpret_cast<ULONG_PTR>(head.Flink);

    while (linkRemote && linkRemote != headRemote) {
        const ULONG_PTR rowRemote = linkRemote - kOffMemory;

        LIST_ENTRY next{};
        ReadProcessMemory(process, reinterpret_cast<LPCVOID>(linkRemote), &next, sizeof(next), nullptr);
        linkRemote = reinterpret_cast<ULONG_PTR>(next.Flink);

        if (!RowMatchesRemote(process, rowRemote, name)) {
            continue;
        }

        UnlinkRemoteList(process, rowRemote + kOffLoad);
        UnlinkRemoteList(process, rowRemote + kOffMemory);
        UnlinkRemoteList(process, rowRemote + kOffInit);
        UnlinkRemoteList(process, rowRemote + kOffHash);
        return true;
    }
    return false;
}

struct LocalRow {
    LIST_ENTRY loadOrder;
    LIST_ENTRY memoryOrder;
    LIST_ENTRY initOrder;
    PVOID base;
    PVOID entry;
    ULONG size;
    Ustr fullPath;
    Ustr shortName;
    ULONG flags;
    USHORT loadCount;
    USHORT tlsIndex;
    LIST_ENTRY hashLinks;
};

void UnlinkLocal(LIST_ENTRY& e) {
    if (!e.Flink || !e.Blink || e.Flink == &e) {
        return;
    }
    e.Blink->Flink = e.Flink;
    e.Flink->Blink = e.Blink;
}

bool CleanLocal(const wchar_t* name) {
    auto* lock = reinterpret_cast<PebLockFn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlAcquirePebLock"));
    auto* unlock = reinterpret_cast<PebLockFn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlReleasePebLock"));

    LocalRow* hit = nullptr;

    if (lock) {
        lock();
    }

    auto* ldr = NtCurrentTeb()->ProcessEnvironmentBlock->Ldr;
    LIST_ENTRY* head = &ldr->InMemoryOrderModuleList;
    LIST_ENTRY* link = head->Flink;

    while (link && link != head) {
        auto* row = reinterpret_cast<LocalRow*>(reinterpret_cast<PUCHAR>(link) - offsetof(LocalRow, memoryOrder));
        link = link->Flink;

        wchar_t shortName[260]{};
        wchar_t fullPath[520]{};
        if (row->shortName.Buffer) {
            wcsncpy_s(shortName, row->shortName.Buffer, _TRUNCATE);
        }
        if (row->fullPath.Buffer) {
            wcsncpy_s(fullPath, row->fullPath.Buffer, _TRUNCATE);
        }

        if (!MatchName(shortName, name) && !MatchName(fullPath, name)) {
            continue;
        }

        hit = row;
        UnlinkLocal(hit->loadOrder);
        UnlinkLocal(hit->memoryOrder);
        UnlinkLocal(hit->initOrder);
        UnlinkLocal(hit->hashLinks);
        break;
    }

    if (unlock) {
        unlock();
    }

    return hit != nullptr;
}

} 

bool ModuleClean(DWORD processId, const wchar_t* moduleName) {
    if (!moduleName) {
        return false;
    }

    if (processId == 0 || processId == GetCurrentProcessId()) {
        return CleanLocal(moduleName);
    }

    HANDLE process = OpenProcess(
        PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, processId);
    if (!process) {
        return false;
    }

    const bool ok = CleanRemote(process, moduleName);
    CloseHandle(process);
    return ok;
}
