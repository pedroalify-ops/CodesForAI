#include "token.h"

#include <Windows.h>
#include <TlHelp32.h>

namespace token {

namespace {

constexpr const wchar_t* k_system_process_names[] = {
    L"services.exe",
    L"winlogon.exe",
    L"spoolsv.exe",
};

HANDLE open_system_token() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return nullptr;

    PROCESSENTRY32W pe = {sizeof(pe)};
    HANDLE token = nullptr;

    if (!Process32FirstW(snap, &pe)) {
        CloseHandle(snap);
        return nullptr;
    }

    do {
        for (const wchar_t* cand : k_system_process_names) {
            if (_wcsicmp(pe.szExeFile, cand) != 0)
                continue;

            HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,
                                      FALSE, pe.th32ProcessID);
            if (!proc)
                continue;

            if (OpenProcessToken(proc, TOKEN_DUPLICATE | TOKEN_QUERY, &token)) {
                CloseHandle(proc);
                CloseHandle(snap);
                return token;
            }
            CloseHandle(proc);
        }
    } while (Process32NextW(snap, &pe));

    CloseHandle(snap);
    return nullptr;
}

bool enable_debug_privilege() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
        return false;
    }

    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid)) {
        CloseHandle(tok);
        return false;
    }

    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    const bool ok = (GetLastError() == ERROR_SUCCESS);
    CloseHandle(tok);
    return ok;
}

}

bool BecomeSystem() {
    HANDLE src = open_system_token();
    if (!src) {
        enable_debug_privilege();
        src = open_system_token();
    }
    if (!src)
        return false;

    HANDLE imp = nullptr;
    const BOOL dup_ok = DuplicateTokenEx(src, TOKEN_ALL_ACCESS, nullptr,
                                         SecurityImpersonation, TokenImpersonation,
                                         &imp);
    CloseHandle(src);
    if (!dup_ok || !imp)
        return false;

    const BOOL applied = SetThreadToken(nullptr, imp);
    CloseHandle(imp);
    return applied != FALSE;
}

void RevertSelf() {
    RevertToSelf();
}

}
