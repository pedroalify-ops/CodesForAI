#include "uixy.h"
#include <windows.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <vector>
#include <string>
#include <random>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")

namespace {

DWORD GetProcessID(const wchar_t* processName) {
    DWORD processId = 0;
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32W);
        if (Process32FirstW(hSnapshot, &pe32)) {
            do {
                if (_wcsicmp(pe32.szExeFile, processName) == 0) {
                    processId = pe32.th32ProcessID;
                    break;
                }
            } while (Process32NextW(hSnapshot, &pe32));
        }
        CloseHandle(hSnapshot);
    }
    return processId;
}

bool WinlogonSpoofin() {
    DWORD systemPid = GetProcessID(L"winlogon.exe");
    if (systemPid == 0) return false;

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, systemPid);
    if (!hProcess) {
        hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, systemPid);
        if (!hProcess) return false;
    }

    HANDLE hSystemToken = NULL;
    if (!OpenProcessToken(hProcess, TOKEN_DUPLICATE | TOKEN_QUERY, &hSystemToken)) {
        CloseHandle(hProcess);
        return false;
    }

    HANDLE hDupToken = NULL;
    if (!DuplicateTokenEx(hSystemToken, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenImpersonation, &hDupToken)) {
        CloseHandle(hSystemToken);
        CloseHandle(hProcess);
        return false;
    }

    if (!ImpersonateLoggedOnUser(hDupToken)) {
        CloseHandle(hDupToken);
        CloseHandle(hSystemToken);
        CloseHandle(hProcess);
        return false;
    }

    CloseHandle(hDupToken);
    CloseHandle(hSystemToken);
    CloseHandle(hProcess);
    return true;
}

void RevertToNormalToken() {
    RevertToSelf();
}

struct ImpersonationScope {
    bool impersonated = false;
    ~ImpersonationScope() {
        if (impersonated) {
            RevertToNormalToken();
        }
    }
};

std::wstring GetCurrentUserSID() {
    HANDLE hToken = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
        return L"";

    DWORD dwSize = 0;
    GetTokenInformation(hToken, TokenUser, NULL, 0, &dwSize);
    if (dwSize == 0) {
        CloseHandle(hToken);
        return L"";
    }

    std::vector<BYTE> buffer(dwSize);
    if (!GetTokenInformation(hToken, TokenUser, buffer.data(), dwSize, &dwSize)) {
        CloseHandle(hToken);
        return L"";
    }

    PTOKEN_USER pTokenUser = reinterpret_cast<PTOKEN_USER>(buffer.data());
    LPWSTR stringSid = NULL;
    if (!ConvertSidToStringSidW(pTokenUser->User.Sid, &stringSid)) {
        CloseHandle(hToken);
        return L"";
    }

    std::wstring sid(stringSid);
    LocalFree(stringSid);
    CloseHandle(hToken);
    return sid;
}

std::wstring ConvertToDevicePath(const std::wstring& dosPath) {
    if (dosPath.length() < 3 || dosPath[1] != L':') {
        return dosPath;
    }

    wchar_t driveLetter[3] = { dosPath[0], L':', L'\0' };
    wchar_t devicePath[MAX_PATH] = { 0 };

    if (QueryDosDeviceW(driveLetter, devicePath, MAX_PATH) == 0) {
        return L"";
    }

    std::wstring result = devicePath;
    result += dosPath.substr(2);
    return result;
}

bool EnablePrivilege(LPCWSTR lpszPrivilege) {
    HANDLE hToken = NULL;
    TOKEN_PRIVILEGES tp;
    LUID luid;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
        return false;

    if (!LookupPrivilegeValueW(NULL, lpszPrivilege, &luid)) {
        CloseHandle(hToken);
        return false;
    }

    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    bool result = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), NULL, NULL);
    DWORD lastError = GetLastError();
    CloseHandle(hToken);
    return result && (lastError == ERROR_SUCCESS);
}

struct FoundEntry {
    std::wstring name;
    FILETIME ft;
};

FILETIME GenerateRandomTimestamp(HKEY hKey, const std::wstring& targetDevicePath) {
    FILETIME ftCurrent;
    GetSystemTimeAsFileTime(&ftCurrent);

    ULARGE_INTEGER uliCurrent;
    uliCurrent.LowPart = ftCurrent.dwLowDateTime;
    uliCurrent.HighPart = ftCurrent.dwHighDateTime;

    const ULONGLONG TWO_DAYS = 48ULL * 3600ULL * 10000000ULL;
    const ULONGLONG THREE_DAYS = 72ULL * 3600ULL * 10000000ULL;

    std::vector<FoundEntry> matchingEntries;

    wchar_t valueName[1024];
    DWORD valueNameSize = 1024;
    BYTE valueData[24];
    DWORD valueDataSize = sizeof(valueData);
    DWORD type = 0;
    DWORD index = 0;

    while (RegEnumValueW(hKey, index++, valueName, &valueNameSize, NULL, &type, valueData, &valueDataSize) == ERROR_SUCCESS) {
        if (_wcsicmp(valueName, targetDevicePath.c_str()) != 0 && type == REG_BINARY && valueDataSize >= sizeof(FILETIME)) {
            FILETIME ftEntry;
            memcpy(&ftEntry, valueData, sizeof(FILETIME));

            ULARGE_INTEGER uliEntry;
            uliEntry.LowPart = ftEntry.dwLowDateTime;
            uliEntry.HighPart = ftEntry.dwHighDateTime;

            if (uliCurrent.QuadPart > uliEntry.QuadPart) {
                ULONGLONG diff = uliCurrent.QuadPart - uliEntry.QuadPart;
                if (diff >= TWO_DAYS && diff <= THREE_DAYS) {
                    matchingEntries.push_back({ valueName, ftEntry });
                }
            }
        }
        valueNameSize = 1024;
        valueDataSize = sizeof(valueData);
    }

    std::random_device rd;
    std::mt19937 gen(rd());

    FILETIME outFt;

    if (!matchingEntries.empty()) {
        std::uniform_int_distribution<size_t> idxDist(0, matchingEntries.size() - 1);
        const FoundEntry& chosen = matchingEntries[idxDist(gen)];

        FILETIME chosenFtLocal;
        FileTimeToLocalFileTime(&chosen.ft, &chosenFtLocal);
        SYSTEMTIME st;
        FileTimeToSystemTime(&chosenFtLocal, &st);

        std::uniform_int_distribution<int> minDist(0, 59);
        std::uniform_int_distribution<int> secDist(0, 59);
        std::uniform_int_distribution<int> msDist(0, 999);

        st.wMinute = minDist(gen);
        st.wSecond = secDist(gen);
        st.wMilliseconds = msDist(gen);

        SYSTEMTIME stUtc;
        TzSpecificLocalTimeToSystemTime(NULL, &st, &stUtc);
        SystemTimeToFileTime(&stUtc, &outFt);
    } else {
        std::uniform_int_distribution<ULONGLONG> offsetDist(TWO_DAYS, THREE_DAYS);
        ULONGLONG randomOffset = offsetDist(gen);

        ULARGE_INTEGER uliSpoofed;
        uliSpoofed.QuadPart = uliCurrent.QuadPart - randomOffset;
        outFt.dwLowDateTime = uliSpoofed.LowPart;
        outFt.dwHighDateTime = uliSpoofed.HighPart;
    }

    return outFt;
}

bool CleanBamEntryInternal(const std::wstring& targetPath, const std::wstring& userSid) {
    std::wstring devicePath = ConvertToDevicePath(targetPath);
    if (devicePath.empty()) {
        return false;
    }

    std::wstring bamSubKeyPrimary = L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\" + userSid;
    std::wstring bamSubKeySecondary = L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings\\" + userSid;

    HKEY hKey = NULL;
    REGSAM accessRights = KEY_READ | KEY_SET_VALUE;
    LONG lRes = RegOpenKeyExW(HKEY_LOCAL_MACHINE, bamSubKeyPrimary.c_str(), 0, accessRights, &hKey);
    if (lRes != ERROR_SUCCESS) {
        lRes = RegOpenKeyExW(HKEY_LOCAL_MACHINE, bamSubKeySecondary.c_str(), 0, accessRights, &hKey);
    }

    if (lRes != ERROR_SUCCESS) {
        return false;
    }

    BYTE buffer[24] = { 0 };
    DWORD dwType = REG_BINARY;
    DWORD dwSize = sizeof(buffer);
    LONG qRes = RegQueryValueExW(hKey, devicePath.c_str(), NULL, &dwType, buffer, &dwSize);

    DWORD writeSize = (qRes == ERROR_SUCCESS && dwSize >= sizeof(FILETIME)) ? dwSize : sizeof(buffer);

    FILETIME ftSpoofed = GenerateRandomTimestamp(hKey, devicePath);
    memcpy(buffer, &ftSpoofed, sizeof(FILETIME));

    lRes = RegSetValueExW(
        hKey,
        devicePath.c_str(),
        0,
        REG_BINARY,
        buffer,
        writeSize
    );

    if (lRes == ERROR_SUCCESS) {
        RegFlushKey(hKey);
    }

    RegCloseKey(hKey);
    return (lRes == ERROR_SUCCESS);
}

}

bool CleanBam(const std::wstring& targetPath) {
    if (targetPath.empty()) {
        return false;
    }

    std::wstring userSid = GetCurrentUserSID();
    if (userSid.empty()) {
        return false;
    }

    EnablePrivilege(SE_DEBUG_NAME);

    ImpersonationScope scope;
    if (!WinlogonSpoofin()) {
        return false;
    }
    scope.impersonated = true;

    return CleanBamEntryInternal(targetPath, userSid);
}

bool CleanBam(const wchar_t* targetPath) {
    if (!targetPath) {
        return false;
    }
    return CleanBam(std::wstring(targetPath));
}

#ifndef BAM_NO_MAIN
int wmain(int argc, wchar_t* argv[]) {
    if (argc < 2) {
        return 1;
    }

    return CleanBam(argv[1]) ? 0 : 1;
}
#endif