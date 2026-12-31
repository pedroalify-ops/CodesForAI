#pragma once

#include <windows.h>
#include <string>
#include "xor.hpp"

namespace Amcache
{
    inline bool Clean()
    {
        const wchar_t* amcachePath = XorStr(L"C:\\Windows\\appcompat\\Programs\\Amcache.hve");
        DWORD attrs = GetFileAttributesW(amcachePath);

        if (attrs == INVALID_FILE_ATTRIBUTES)
            return false;

        SetFileAttributesW(amcachePath, FILE_ATTRIBUTE_NORMAL);

        if (DeleteFileW(amcachePath))
            return true;

        HANDLE hFile = CreateFileW(amcachePath, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE)
            return false;

        LARGE_INTEGER fileSize{};
        if (!GetFileSizeEx(hFile, &fileSize))
        {
            CloseHandle(hFile);
            return false;
        }

        const DWORD maxSize = 10 * 1024 * 1024;
        DWORD sizeToWrite = (DWORD)std::min((LONGLONG)maxSize, fileSize.QuadPart);

        std::vector<char> zeros(sizeToWrite, 0);
        DWORD written;
        WriteFile(hFile, zeros.data(), sizeToWrite, &written, nullptr);

        CloseHandle(hFile);
        return true;
    }

    inline bool CleanRegistry()
    {
        const wchar_t* regPaths[] = {
            XorStr(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore"),
            XorStr(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store"),
            XorStr(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Persisted")
        };

        for (int i = 0; i < 3; ++i)
        {
            HKEY hKey;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, regPaths[i], 0, KEY_ALL_ACCESS, &hKey) != ERROR_SUCCESS)
                continue;

            wchar_t subKeyName[256];
            DWORD subKeyNameSize = 256;
            DWORD index = 0;

            while (RegEnumKeyExW(hKey, index, subKeyName, &subKeyNameSize, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS)
            {
                if (wcsstr(subKeyName, XorStr(L"Client")) || wcsstr(subKeyName, XorStr(L"inject")) || wcsstr(subKeyName, XorStr(L"System32")))
                    RegDeleteTreeW(hKey, subKeyName);
                else
                    index++;

                subKeyNameSize = 256;
            }

            RegCloseKey(hKey);
        }

        return true;
    }
}
