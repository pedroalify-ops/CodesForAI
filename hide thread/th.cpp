#include "thread.hpp"

#include <winternl.h>

namespace {

constexpr ULONG kMaxHidden = 32;
constexpr ULONG kProcThreadOffsetX64 = 0x100;
constexpr ULONG kThreadHideFromDebugger = 0x11;

using FnNtQuerySystemInformation = NTSTATUS(NTAPI*)(
    SYSTEM_INFORMATION_CLASS,
    PVOID,
    ULONG,
    PULONG);

using FnNtGetNextThread = NTSTATUS(NTAPI*)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);

FnNtQuerySystemInformation RealNtQuerySystemInformation = nullptr;
FnNtGetNextThread RealNtGetNextThread = nullptr;

DWORD gHidden[kMaxHidden]{};
ULONG gHiddenCount = 0;

std::uint8_t gPatchQsi[32]{};
std::uint8_t gPatchNext[32]{};
void* gGateQsi = nullptr;
void* gGateNext = nullptr;
bool gReady = false;

bool IsHidden(DWORD tid) {
    for (ULONG i = 0; i < gHiddenCount; ++i) {
        if (gHidden[i] == tid) {
            return true;
        }
    }
    return false;
}

void RegisterId(DWORD tid) {
    if (tid == 0) {
        return;
    }
    for (ULONG i = 0; i < gHiddenCount; ++i) {
        if (gHidden[i] == tid) {
            return;
        }
    }
    if (gHiddenCount < kMaxHidden) {
        gHidden[gHiddenCount++] = tid;
    }
}

void WriteAbsJump(void* at, void* target) {
    auto* p = static_cast<std::uint8_t*>(at);
    p[0] = 0xFF;
    p[1] = 0x25;
    p[2] = 0x00;
    p[3] = 0x00;
    p[4] = 0x00;
    p[5] = 0x00;
    *reinterpret_cast<void**>(p + 6) = target;
}

bool PlaceHook(void* target, void* handler, void** originalOut, std::uint8_t* backup, void** gateStorage) {
    if (!target || !handler) {
        return false;
    }

    DWORD oldProt = 0;
    if (!VirtualProtect(target, 14, PAGE_EXECUTE_READWRITE, &oldProt)) {
        return false;
    }

    memcpy(backup, target, 14);

    void* gate = VirtualAlloc(nullptr, 48, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!gate) {
        VirtualProtect(target, 14, oldProt, &oldProt);
        return false;
    }

    auto* g = static_cast<std::uint8_t*>(gate);
    memcpy(g, backup, 14);
    WriteAbsJump(g + 14, static_cast<std::uint8_t*>(target) + 14);

    WriteAbsJump(target, handler);

    FlushInstructionCache(GetCurrentProcess(), target, 14);
    VirtualProtect(target, 14, oldProt, &oldProt);

    *gateStorage = gate;
    if (originalOut) {
        *originalOut = gate;
    }
    return true;
}

void StripThreads(PVOID buffer, ULONG length, PULONG returnLength) {
    if (!buffer) {
        return;
    }

    ULONG totalShrink = 0;
    auto* cursor = static_cast<PUCHAR>(buffer);
    const auto* end = cursor + length;

    while (cursor < end) {
        auto* proc = reinterpret_cast<SYSTEM_PROCESS_INFORMATION*>(cursor);
        if (proc->NextEntryOffset == 0 && cursor != buffer) {
            break;
        }

        const ULONG oldThreadCount = proc->NumberOfThreads;
        if (oldThreadCount == 0) {
            if (proc->NextEntryOffset == 0) {
                break;
            }
            cursor += proc->NextEntryOffset;
            continue;
        }

        auto* threads =
            reinterpret_cast<SYSTEM_THREAD_INFORMATION*>(cursor + kProcThreadOffsetX64);

        ULONG write = 0;
        for (ULONG read = 0; read < oldThreadCount; ++read) {
            const DWORD tid = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(threads[read].ClientId.UniqueThread));
            if (IsHidden(tid)) {
                continue;
            }
            if (write != read) {
                threads[write] = threads[read];
            }
            ++write;
        }

        const ULONG removed = oldThreadCount - write;
        if (removed > 0) {
            const ULONG delta = removed * sizeof(SYSTEM_THREAD_INFORMATION);
            PUCHAR afterThreads = reinterpret_cast<PUCHAR>(threads) + oldThreadCount * sizeof(SYSTEM_THREAD_INFORMATION);
            ULONG tail = 0;

            if (proc->NextEntryOffset != 0) {
                tail = proc->NextEntryOffset - (afterThreads - cursor);
            } else {
                tail = static_cast<ULONG>(end - afterThreads);
            }

            if (tail > 0 && afterThreads + tail <= end) {
                memmove(afterThreads - delta, afterThreads, tail);
            }

            proc->NumberOfThreads = write;
            if (proc->NextEntryOffset != 0) {
                proc->NextEntryOffset -= delta;
            }
            totalShrink += delta;
        }

        if (proc->NextEntryOffset == 0) {
            break;
        }
        cursor += proc->NextEntryOffset;
    }

    if (returnLength && totalShrink > 0 && *returnLength >= totalShrink) {
        *returnLength -= totalShrink;
    }
}

NTSTATUS NTAPI HookNtQuerySystemInformation(
    SYSTEM_INFORMATION_CLASS cls,
    PVOID buffer,
    ULONG length,
    PULONG returnLength) {
    const NTSTATUS status =
        RealNtQuerySystemInformation(cls, buffer, length, returnLength);

    if (status >= 0 && gHiddenCount > 0 && buffer) {
        if (cls == SystemProcessInformation) {
            StripThreads(buffer, length, returnLength);
        }
    }
    return status;
}

NTSTATUS NTAPI HookNtGetNextThread(
    HANDLE processHandle,
    HANDLE threadHandle,
    ACCESS_MASK desiredAccess,
    ULONG attributes,
    ULONG flags,
    PHANDLE newThreadHandle) {
    if (!RealNtGetNextThread) {
        return static_cast<NTSTATUS>(0xC0000001L);
    }

    HANDLE cursor = threadHandle;
    for (int attempts = 0; attempts < 4096; ++attempts) {
        HANDLE out = nullptr;
        const NTSTATUS st = RealNtGetNextThread(processHandle, cursor, desiredAccess, attributes, flags, &out);
        if (st < 0) {
            return st;
        }

        if (cursor != nullptr && cursor != threadHandle) {
            CloseHandle(cursor);
        }

        const DWORD tid = GetThreadId(out);
        if (!IsHidden(tid)) {
            if (newThreadHandle) {
                *newThreadHandle = out;
            } else if (out) {
                CloseHandle(out);
            }
            return st;
        }

        cursor = out;
    }

    return static_cast<NTSTATUS>(0xC000003AL);
}

bool Restore(void* target, std::uint8_t* backup, void** gate) {
    if (!target || !backup) {
        return false;
    }
    DWORD oldProt = 0;
    if (VirtualProtect(target, 14, PAGE_EXECUTE_READWRITE, &oldProt)) {
        memcpy(target, backup, 14);
        FlushInstructionCache(GetCurrentProcess(), target, 14);
        VirtualProtect(target, 14, oldProt, &oldProt);
    }
    if (gate && *gate) {
        VirtualFree(*gate, 0, MEM_RELEASE);
        *gate = nullptr;
    }
    return true;
}

} 

bool ThreadVeilInstall() {
    if (gReady) {
        return true;
    }

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) {
        return false;
    }

    void* qsi = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtQuerySystemInformation"));
    void* next = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtGetNextThread"));

    if (!qsi || !PlaceHook(qsi, reinterpret_cast<void*>(HookNtQuerySystemInformation),
                           reinterpret_cast<void**>(&RealNtQuerySystemInformation), gPatchQsi, &gGateQsi)) {
        return false;
    }

    if (next) {
        PlaceHook(next, reinterpret_cast<void*>(HookNtGetNextThread),
                  reinterpret_cast<void**>(&RealNtGetNextThread), gPatchNext, &gGateNext);
    }

    gReady = true;
    return true;
}

void ThreadVeilUninstall() {
    if (!gReady) {
        return;
    }

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        void* qsi = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtQuerySystemInformation"));
        void* next = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtGetNextThread"));
        Restore(qsi, gPatchQsi, &gGateQsi);
        Restore(next, gPatchNext, &gGateNext);
    }

    gHiddenCount = 0;
    gReady = false;
    RealNtQuerySystemInformation = nullptr;
    RealNtGetNextThread = nullptr;
}

bool ThreadVeilRegister(DWORD threadId) {
    if (threadId == 0) {
        return false;
    }
    RegisterId(threadId);

    const auto fn = reinterpret_cast<NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG)>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationThread"));
    if (!fn) {
        return true;
    }

    HANDLE th = OpenThread(THREAD_SET_INFORMATION, FALSE, threadId);
    if (th) {
        fn(th, kThreadHideFromDebugger, nullptr, 0);
        CloseHandle(th);
    }
    return true;
}

bool ThreadVeilRegisterHandle(HANDLE threadHandle) {
    if (!threadHandle) {
        return false;
    }
    return ThreadVeilRegister(GetThreadId(threadHandle));
}

bool ThreadVeilRegisterCurrent() {
    return ThreadVeilRegister(GetCurrentThreadId());
}
