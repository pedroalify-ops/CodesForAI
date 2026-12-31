#pragma once

#include <windows.h>
#include <string>

namespace Signature
{
    inline bool Replace()
    {
        wchar_t exePath[MAX_PATH]{};
        GetModuleFileNameW(nullptr, exePath, MAX_PATH);

        HANDLE hFile = CreateFileW(exePath, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return false;

        DWORD size = GetFileSize(hFile, nullptr);
        HANDLE hMapping = CreateFileMappingW(hFile, nullptr, PAGE_READWRITE, 0, 0, nullptr);
        if (!hMapping)
        {
            CloseHandle(hFile);
            return false;
        }

        LPVOID ptr = MapViewOfFile(hMapping, FILE_MAP_WRITE, 0, 0, 0);
        if (!ptr)
        {
            CloseHandle(hMapping);
            CloseHandle(hFile);
            return false;
        }

        BYTE* data = (BYTE*)ptr;
        for (DWORD i = 0; i < size - 2; ++i)
        {
            if (data[i] == 0xFF && data[i + 1] == 0x15)
            {
                data[i] = 0xE8;
                data[i + 1] = 0x00;
            }
        }

        UnmapViewOfFile(ptr);
        CloseHandle(hMapping);
        CloseHandle(hFile);

        return true;
    }
}
