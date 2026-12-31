#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <random>

namespace Entropy
{
    inline std::vector<BYTE> GenLowEntropy(size_t size)
    {
        std::vector<BYTE> data(size);
        for (size_t i = 0; i < size; ++i)
            data[i] = (i % 4 == 3) ? 0xFF : 0x00;
        return data;
    }

    inline bool AddOverlay()
    {
        wchar_t exePath[MAX_PATH]{};
        GetModuleFileNameW(nullptr, exePath, MAX_PATH);

        HANDLE hFile = CreateFileW(exePath, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return false;

        SetFilePointer(hFile, 0, nullptr, FILE_END);

        auto data = GenLowEntropy(10240);
        DWORD written;
        WriteFile(hFile, data.data(), (DWORD)data.size(), &written, nullptr);

        CloseHandle(hFile);
        return true;
    }

    inline bool AddStrings()
    {
        wchar_t exePath[MAX_PATH]{};
        GetModuleFileNameW(nullptr, exePath, MAX_PATH);

        HANDLE hFile = CreateFileW(exePath, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return false;

        SetFilePointer(hFile, 0, nullptr, FILE_END);

        const char* strs[] = {
            "Microsoft Corporation", "Windows Operating System",
            "Copyright (C) Microsoft Corporation. All rights reserved.",
            "System32", "kernel32.dll", "user32.dll"
        };

        for (auto str : strs)
        {
            DWORD written;
            WriteFile(hFile, str, (DWORD)strlen(str) + 1, &written, nullptr);
        }

        CloseHandle(hFile);
        return true;
    }
}
