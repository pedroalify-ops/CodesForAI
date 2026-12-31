#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <winternl.h>
#include <MinHook.h>
#include <iostream>
#include <cwctype>

#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "kernel32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "MinHook_134_lib/lib/libMinHook.x64.lib")

constexpr wchar_t TARGET_NAME[] = L"notepad.exe";
constexpr size_t TARGET_LEN = (sizeof(TARGET_NAME) / sizeof(wchar_t)) - 1;

typedef NTSTATUS(NTAPI* fnNtCreateFile)(
    PHANDLE FileHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    PIO_STATUS_BLOCK IoStatusBlock,
    PLARGE_INTEGER AllocationSize,
    ULONG FileAttributes,
    ULONG ShareAccess,
    ULONG CreateDisposition,
    ULONG CreateOptions,
    PVOID EaBuffer,
    ULONG EaLength
);

typedef NTSTATUS(NTAPI* fnNtOpenFile)(
    PHANDLE FileHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    PIO_STATUS_BLOCK IoStatusBlock,
    ULONG ShareAccess,
    ULONG OpenOptions
);

fnNtCreateFile OriginalNtCreateFile = nullptr;
fnNtOpenFile OriginalNtOpenFile = nullptr;

constexpr size_t LOG_QUEUE_SIZE = 32;
constexpr size_t MAX_LOG_FILENAME = 260;

struct LogEntry {
    wchar_t fileName[MAX_LOG_FILENAME];
    bool isOpenFile;
};

SRWLOCK g_LogLock = SRWLOCK_INIT;
LogEntry g_LogQueue[LOG_QUEUE_SIZE];
size_t g_LogHead = 0;
size_t g_LogTail = 0;

__forceinline wchar_t FastToLower(wchar_t c) {
    if (c >= L'A' && c <= L'Z') {
        return c + (L'a' - L'A');
    }
    return c;
}

bool CheckFileName(const UNICODE_STRING* FileName, const wchar_t** outBaseName, size_t* outBaseLen) {
    if (!FileName || !FileName->Buffer) return false;

    const size_t totalChars = FileName->Length / sizeof(WCHAR);
    if (totalChars < 4) return false;

    const wchar_t* buf = FileName->Buffer;

    if (buf[totalChars - 3] != L'.' ||
        FastToLower(buf[totalChars - 2]) != L'p' ||
        FastToLower(buf[totalChars - 1]) != L'f') {
        return false;
    }

    size_t nameStart = 0;
    for (size_t i = totalChars; i > 0; --i) {
        if (buf[i - 1] == L'\\' || buf[i - 1] == L'/') {
            nameStart = i;
            break;
        }
    }

    const wchar_t* baseName = buf + nameStart;
    const size_t baseLen = totalChars - nameStart;

    if (baseLen < TARGET_LEN + 3) return false;

    const size_t maxSearchIdx = baseLen - 3 - TARGET_LEN;
    for (size_t i = 0; i <= maxSearchIdx; ++i) {
        bool match = true;
        for (size_t j = 0; j < TARGET_LEN; ++j) {
            if (FastToLower(baseName[i + j]) != TARGET_NAME[j]) {
                match = false;
                break;
            }
        }
        if (match) {
            if (outBaseName) *outBaseName = baseName;
            if (outBaseLen) *outBaseLen = baseLen;
            return true;
        }
    }

    return false;
}

void EnqueueLog(const wchar_t* baseName, size_t baseLen, bool isOpenFile) {
    if (!TryAcquireSRWLockExclusive(&g_LogLock)) {
        return;
    }

    size_t nextHead = (g_LogHead + 1) % LOG_QUEUE_SIZE;
    if (nextHead != g_LogTail) {
        size_t copyLen = (baseLen < MAX_LOG_FILENAME - 1) ? baseLen : (MAX_LOG_FILENAME - 1);
        for (size_t i = 0; i < copyLen; ++i) {
            g_LogQueue[g_LogHead].fileName[i] = baseName[i];
        }
        g_LogQueue[g_LogHead].fileName[copyLen] = L'\0';
        g_LogQueue[g_LogHead].isOpenFile = isOpenFile;
        g_LogHead = nextHead;
    }

    ReleaseSRWLockExclusive(&g_LogLock);
}

NTSTATUS NTAPI HookedNtCreateFile(
    PHANDLE FileHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    PIO_STATUS_BLOCK IoStatusBlock,
    PLARGE_INTEGER AllocationSize,
    ULONG FileAttributes,
    ULONG ShareAccess,
    ULONG CreateDisposition,
    ULONG CreateOptions,
    PVOID EaBuffer,
    ULONG EaLength
) {
    if (ObjectAttributes && ObjectAttributes->ObjectName) {
        const wchar_t* baseName = nullptr;
        size_t baseLen = 0;
        if (CheckFileName(ObjectAttributes->ObjectName, &baseName, &baseLen)) {
            EnqueueLog(baseName, baseLen, false);
            return STATUS_ACCESS_DENIED;
        }
    }

    return OriginalNtCreateFile(
        FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
        AllocationSize, FileAttributes, ShareAccess,
        CreateDisposition, CreateOptions, EaBuffer, EaLength);
}

NTSTATUS NTAPI HookedNtOpenFile(
    PHANDLE FileHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    PIO_STATUS_BLOCK IoStatusBlock,
    ULONG ShareAccess,
    ULONG OpenOptions
) {
    if (ObjectAttributes && ObjectAttributes->ObjectName) {
        const wchar_t* baseName = nullptr;
        size_t baseLen = 0;
        if (CheckFileName(ObjectAttributes->ObjectName, &baseName, &baseLen)) {
            EnqueueLog(baseName, baseLen, true);
            return STATUS_ACCESS_DENIED;
        }
    }

    return OriginalNtOpenFile(
        FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
        ShareAccess, OpenOptions);
}

bool InitializeHooks(bool& outCreateHooked, bool& outOpenHooked) {
    outCreateHooked = false;
    outOpenHooked = false;

    if (MH_Initialize() != MH_OK) return false;

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return false;

    void* pNtCreateFile = GetProcAddress(hNtdll, "NtCreateFile");
    if (pNtCreateFile) {
        if (MH_CreateHook(pNtCreateFile, HookedNtCreateFile, reinterpret_cast<LPVOID*>(&OriginalNtCreateFile)) == MH_OK) {
            outCreateHooked = (MH_EnableHook(pNtCreateFile) == MH_OK);
        }
    }

    void* pNtOpenFile = GetProcAddress(hNtdll, "NtOpenFile");
    if (pNtOpenFile) {
        if (MH_CreateHook(pNtOpenFile, HookedNtOpenFile, reinterpret_cast<LPVOID*>(&OriginalNtOpenFile)) == MH_OK) {
            outOpenHooked = (MH_EnableHook(pNtOpenFile) == MH_OK);
        }
    }

    return outCreateHooked || outOpenHooked;
}

void ShutdownHooks() {
    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
}

void FlushLogs(bool hasConsole) {
    while (true) {
        LogEntry entry{};
        bool hasEntry = false;

        AcquireSRWLockExclusive(&g_LogLock);
        if (g_LogTail != g_LogHead) {
            entry = g_LogQueue[g_LogTail];
            g_LogTail = (g_LogTail + 1) % LOG_QUEUE_SIZE;
            hasEntry = true;
        }
        ReleaseSRWLockExclusive(&g_LogLock);

        if (!hasEntry) break;

        const wchar_t* apiName = entry.isOpenFile ? L"NtOpenFile" : L"NtCreateFile";

        if (hasConsole) {
            std::wcout << L"[BLOCKED][" << apiName << L"] " << entry.fileName << std::endl;
        }

        wchar_t dbgBuf[320];
        wsprintfW(dbgBuf, L"[BLOCKED][%s] %s\n", apiName, entry.fileName);
        OutputDebugStringW(dbgBuf);
    }
}

DWORD WINAPI WorkerThread(LPVOID lpParam) {
    bool createHooked = false;
    bool openHooked = false;
    InitializeHooks(createHooked, openHooked);

    DWORD sessionId = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &sessionId);
    const bool isInteractiveSession = (sessionId != 0);

    FILE* fOut = nullptr;
    bool hasConsole = false;

    if (isInteractiveSession) {
        if (AllocConsole()) {
            freopen_s(&fOut, "CONOUT$", "w", stdout);
            hasConsole = true;

            std::wcout << L"Target        : *" << TARGET_NAME << L"*.pf" << std::endl;
            std::wcout << L"NtCreateFile  : " << (createHooked ? L"OK" : L"FAIL") << std::endl;
            std::wcout << L"NtOpenFile    : " << (openHooked ? L"OK" : L"FAIL") << std::endl;
            std::wcout << L"Press Ctrl + L to exit." << std::endl;
        }
    }

    SECURITY_DESCRIPTOR sd{};
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
    SECURITY_ATTRIBUTES sa{ sizeof(SECURITY_ATTRIBUTES), &sd, FALSE };

    HANDLE hExitEvent = CreateEventW(&sa, TRUE, FALSE, L"Global\\AppExitEvent");
    if (!hExitEvent) {
        hExitEvent = CreateEventW(&sa, TRUE, FALSE, L"Local\\AppExitEvent");
    }

    while (true) {
        FlushLogs(hasConsole);

        if (isInteractiveSession) {
            if ((GetAsyncKeyState(VK_CONTROL) & 0x8000) && (GetAsyncKeyState('L') & 0x8000)) {
                break;
            }
        }

        if (hExitEvent && WaitForSingleObject(hExitEvent, 0) == WAIT_OBJECT_0) {
            break;
        }

        Sleep(100);
    }

    if (hExitEvent) {
        CloseHandle(hExitEvent);
    }

    ShutdownHooks();
    Sleep(50);

    if (fOut) {
        fclose(fOut);
    }
    if (hasConsole) {
        FreeConsole();
    }

    FreeLibraryAndExitThread((HMODULE)lpParam, 0);
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        HANDLE hThread = CreateThread(NULL, 0, WorkerThread, hModule, 0, NULL);
        if (hThread) {
            CloseHandle(hThread);
        }
    }
    return TRUE;
}
