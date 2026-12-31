#ifdef _WIN32

#include "nt_direct.hpp"

#include <winternl.h>

#include <algorithm>
#include <cstring>
#include <vector>

namespace {

std::uint8_t* gGate = nullptr;
NtDirectTable gSsn{};

std::uint8_t* NtdllBase() {
    const auto* peb = reinterpret_cast<PPEB>(__readgsqword(0x60));
    if (peb == nullptr || peb->Ldr == nullptr) {
        return nullptr;
    }

    const LIST_ENTRY* head = &peb->Ldr->InMemoryOrderModuleList;
    for (const LIST_ENTRY* link = head->Flink; link != head; link = link->Flink) {
        const auto* entry = CONTAINING_RECORD(link, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (entry->DllBase == nullptr) {
            continue;
        }
        const auto* name = reinterpret_cast<const UNICODE_STRING*>(&entry->FullDllName);
        if (name->Buffer == nullptr || name->Length < 10) {
            continue;
        }
        if (_wcsicmp(name->Buffer, L"C:\\Windows\\System32\\ntdll.dll") == 0 ||
            wcsstr(name->Buffer, L"ntdll.dll") != nullptr) {
            return static_cast<std::uint8_t*>(entry->DllBase);
        }
    }
    return nullptr;
}

void* ExportRva(std::uint8_t* base, const char* name) {
    const auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return nullptr;
    }
    const auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return nullptr;
    }

    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        return nullptr;
    }

    const auto* exp = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(base + dir.VirtualAddress);
    const auto* names = reinterpret_cast<const DWORD*>(base + exp->AddressOfNames);
    const auto* funcs = reinterpret_cast<const DWORD*>(base + exp->AddressOfFunctions);
    const auto* ords = reinterpret_cast<const WORD*>(base + exp->AddressOfNameOrdinals);

    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        const char* en = reinterpret_cast<const char*>(base + names[i]);
        if (strcmp(en, name) != 0) {
            continue;
        }
        const DWORD rva = funcs[ords[i]];
        return base + rva;
    }
    return nullptr;
}

std::uint32_t ReadSsn(std::uint8_t* fn) {
    if (fn == nullptr) {
        return 0;
    }
    if (fn[0] == 0x4C && fn[1] == 0x8B && fn[2] == 0xD1 && fn[3] == 0xB8) {
        return *reinterpret_cast<std::uint32_t*>(fn + 4);
    }
    if (fn[0] == 0xB8) {
        return *reinterpret_cast<std::uint32_t*>(fn + 1);
    }
    return 0;
}

std::uint32_t HaloSsn(std::uint8_t* fn, std::uint8_t* ntdll, std::size_t maxUp, std::size_t maxDown) {
    const std::uint32_t direct = ReadSsn(fn);
    if (direct != 0) {
        return direct;
    }

    for (std::size_t i = 1; i <= maxDown; ++i) {
        auto* down = fn + i * 32;
        const std::uint32_t ssn = ReadSsn(down);
        if (ssn != 0) {
            return ssn > i ? ssn - static_cast<std::uint32_t>(i) : 0;
        }
    }

    for (std::size_t i = 1; i <= maxUp; ++i) {
        if (fn < ntdll + i * 32) {
            break;
        }
        auto* up = fn - i * 32;
        const std::uint32_t ssn = ReadSsn(up);
        if (ssn != 0) {
            return ssn + static_cast<std::uint32_t>(i);
        }
    }
    return 0;
}

struct ExportWalk {
    const char* name;
    std::uint8_t* address;
    std::uint32_t ssn;
};

bool ResolveAll(std::uint8_t* ntdll, NtDirectTable& out) {
    const auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(ntdll);
    const auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(ntdll + dos->e_lfanew);
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    const auto* exp = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(ntdll + dir.VirtualAddress);
    const auto* names = reinterpret_cast<const DWORD*>(ntdll + exp->AddressOfNames);
    const auto* funcs = reinterpret_cast<const DWORD*>(ntdll + exp->AddressOfFunctions);
    const auto* ords = reinterpret_cast<const WORD*>(ntdll + exp->AddressOfNameOrdinals);

    std::vector<ExportWalk> zw;
    zw.reserve(exp->NumberOfNames);

    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        const char* name = reinterpret_cast<const char*>(ntdll + names[i]);
        if (name[0] != 'Z' || name[1] != 'w') {
            continue;
        }
        const DWORD rva = funcs[ords[i]];
        auto* va = ntdll + rva;
        const std::uint32_t ssn = ReadSsn(va);
        if (ssn == 0) {
            continue;
        }
        zw.push_back({name, va, ssn});
    }

    std::sort(zw.begin(), zw.end(), [](const ExportWalk& a, const ExportWalk& b) { return a.address < b.address; });

    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        const char* name = reinterpret_cast<const char*>(ntdll + names[i]);
        if (name[0] != 'Z' || name[1] != 'w') {
            continue;
        }
        const DWORD rva = funcs[ords[i]];
        auto* va = ntdll + rva;

        std::uint32_t ssn = ReadSsn(va);
        if (ssn == 0) {
            const auto it = std::lower_bound(
                zw.begin(),
                zw.end(),
                ExportWalk{name, va, 0},
                [](const ExportWalk& a, const ExportWalk& b) { return a.address < b.address; });
            if (it != zw.begin() && it != zw.end()) {
                const auto prev = it - 1;
                const std::size_t delta = (va - prev->address) / 32;
                ssn = prev->ssn + static_cast<std::uint32_t>(delta);
            }
        }
        if (ssn == 0) {
            ssn = HaloSsn(va, ntdll, 64, 64);
        }
        if (ssn == 0) {
            continue;
        }

        if (strcmp(name, "ZwOpenProcess") == 0) {
            out.openProcess = ssn;
        } else if (strcmp(name, "ZwAllocateVirtualMemory") == 0) {
            out.allocateVirtualMemory = ssn;
        } else if (strcmp(name, "ZwWriteVirtualMemory") == 0) {
            out.writeVirtualMemory = ssn;
        } else if (strcmp(name, "ZwProtectVirtualMemory") == 0) {
            out.protectVirtualMemory = ssn;
        } else if (strcmp(name, "ZwCreateThreadEx") == 0) {
            out.createThreadEx = ssn;
        } else if (strcmp(name, "ZwWaitForSingleObject") == 0) {
            out.waitForSingleObject = ssn;
        } else if (strcmp(name, "ZwClose") == 0) {
            out.close = ssn;
        }
    }

    return out.openProcess != 0 && out.allocateVirtualMemory != 0 && out.writeVirtualMemory != 0 &&
           out.protectVirtualMemory != 0 && out.createThreadEx != 0 && out.close != 0;
}

void PatchGate(std::uint32_t ssn) {
    *reinterpret_cast<std::uint32_t*>(gGate + 4) = ssn;
}

} 

bool NtDirectInit(NtDirectTable& out) {
    std::uint8_t* ntdll = NtdllBase();
    if (ntdll == nullptr) {
        ntdll = reinterpret_cast<std::uint8_t*>(GetModuleHandleW(L"ntdll.dll"));
    }
    if (ntdll == nullptr) {
        return false;
    }

    if (!ResolveAll(ntdll, out)) {
        return false;
    }
    gSsn = out;

    static const std::uint8_t kTemplate[] = {
        0x4C,
        0x8B,
        0xD1,
        0xB8,
        0,
        0,
        0,
        0,
        0x0F,
        0x05,
        0xC3,
    };

    gGate = static_cast<std::uint8_t*>(VirtualAlloc(nullptr, sizeof(kTemplate), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (gGate == nullptr) {
        return false;
    }
    memcpy(gGate, kTemplate, sizeof(kTemplate));
    return true;
}

void NtDirectShutdown() {
    if (gGate != nullptr) {
        VirtualFree(gGate, 0, MEM_RELEASE);
        gGate = nullptr;
    }
}

NTSTATUS NtDirectOpenProcess(PHANDLE processHandle, ACCESS_MASK access, PVOID objectAttributes, PVOID clientId) {
    PatchGate(gSsn.openProcess);
    using Fn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID, PVOID);
    return reinterpret_cast<Fn>(gGate)(processHandle, access, objectAttributes, clientId);
}

NTSTATUS NtDirectAllocateVirtualMemory(
    HANDLE processHandle,
    PVOID* baseAddress,
    ULONG_PTR zeroBits,
    PSIZE_T regionSize,
    ULONG allocationType,
    ULONG protect) {
    PatchGate(gSsn.allocateVirtualMemory);
    using Fn = NTSTATUS(NTAPI*)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    return reinterpret_cast<Fn>(gGate)(processHandle, baseAddress, zeroBits, regionSize, allocationType, protect);
}

NTSTATUS NtDirectWriteVirtualMemory(
    HANDLE processHandle,
    PVOID baseAddress,
    PVOID buffer,
    SIZE_T bytes,
    PSIZE_T written) {
    PatchGate(gSsn.writeVirtualMemory);
    using Fn = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
    return reinterpret_cast<Fn>(gGate)(processHandle, baseAddress, buffer, bytes, written);
}

NTSTATUS NtDirectProtectVirtualMemory(
    HANDLE processHandle,
    PVOID* baseAddress,
    PSIZE_T regionSize,
    ULONG newProtect,
    PULONG oldProtect) {
    PatchGate(gSsn.protectVirtualMemory);
    using Fn = NTSTATUS(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
    return reinterpret_cast<Fn>(gGate)(processHandle, baseAddress, regionSize, newProtect, oldProtect);
}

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
    PVOID attributeList) {
    PatchGate(gSsn.createThreadEx);
    using Fn = NTSTATUS(NTAPI*)(
        PHANDLE,
        ACCESS_MASK,
        PVOID,
        HANDLE,
        PVOID,
        PVOID,
        ULONG,
        SIZE_T,
        SIZE_T,
        SIZE_T,
        PVOID);
    return reinterpret_cast<Fn>(gGate)(
        threadHandle,
        desiredAccess,
        objectAttributes,
        processHandle,
        startRoutine,
        argument,
        createFlags,
        zeroBits,
        stackSize,
        maximumStackSize,
        attributeList);
}

NTSTATUS NtDirectWaitForSingleObject(HANDLE handle, BOOLEAN alertable, PLARGE_INTEGER timeout) {
    if (gSsn.waitForSingleObject == 0) {
        return STATUS_NOT_IMPLEMENTED;
    }
    PatchGate(gSsn.waitForSingleObject);
    using Fn = NTSTATUS(NTAPI*)(HANDLE, BOOLEAN, PLARGE_INTEGER);
    return reinterpret_cast<Fn>(gGate)(handle, alertable, timeout);
}

NTSTATUS NtDirectClose(HANDLE handle) {
    PatchGate(gSsn.close);
    using Fn = NTSTATUS(NTAPI*)(HANDLE);
    return reinterpret_cast<Fn>(gGate)(handle);
}

#else

#include "nt_direct.hpp"

bool NtDirectInit(NtDirectTable&) {
    return false;
}
void NtDirectShutdown() {}
NTSTATUS NtDirectOpenProcess(PHANDLE, ACCESS_MASK, PVOID, PVOID) {
    return 0;
}
NTSTATUS NtDirectAllocateVirtualMemory(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG) {
    return 0;
}
NTSTATUS NtDirectWriteVirtualMemory(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T) {
    return 0;
}
NTSTATUS NtDirectProtectVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG) {
    return 0;
}
NTSTATUS NtDirectCreateThreadEx(
    PHANDLE,
    ACCESS_MASK,
    PVOID,
    HANDLE,
    PVOID,
    PVOID,
    ULONG,
    SIZE_T,
    SIZE_T,
    SIZE_T,
    PVOID) {
    return 0;
}
NTSTATUS NtDirectWaitForSingleObject(HANDLE, BOOLEAN, PLARGE_INTEGER) {
    return 0;
}
NTSTATUS NtDirectClose(HANDLE) {
    return 0;
}

#endif
