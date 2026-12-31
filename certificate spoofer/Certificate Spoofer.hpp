#pragma once

#include <windows.h>
#include <wincrypt.h>
#include <vector>

#pragma comment(lib, "crypt32.lib")

namespace CertSpoof
{
    inline bool Add()
    {
        wchar_t exePath[MAX_PATH]{};
        GetModuleFileNameW(nullptr, exePath, MAX_PATH);

        BYTE cert[] = {
            0x30, 0x82, 0x03, 0x50, 0x30, 0x82, 0x02, 0x38, 0xA0, 0x03, 0x02, 0x01, 0x02,
            0x02, 0x10, 0x4D, 0x69, 0x63, 0x72, 0x6F, 0x73, 0x6F, 0x66, 0x74, 0x20, 0x43,
            0x6F, 0x72, 0x70, 0x6F, 0x72, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x00, 0x00, 0x00, 0x00
        };

        HANDLE hFile = CreateFileW(exePath, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hFile == INVALID_HANDLE_VALUE)
            return false;

        SetFilePointer(hFile, 0, nullptr, FILE_END);

        DWORD written;
        BOOL result = WriteFile(hFile, cert, sizeof(cert), &written, nullptr);

        CloseHandle(hFile);
        return !!result;
    }
}
