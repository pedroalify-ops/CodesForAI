#pragma once

#include <windows.h>
#include <string>

namespace SilentExec
{
    inline bool ExecuteSilent(const std::wstring& cmd)
    {
        STARTUPINFOW si{sizeof(si)};
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;

        PROCESS_INFORMATION pi{};
        BOOL result = CreateProcessW(nullptr, (LPWSTR)cmd.c_str(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);

        if (result)
        {
            WaitForSingleObject(pi.hProcess, 30000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }

        return !!result;
    }

    inline bool ExecuteCmd(const std::wstring& cmd)
    {
        return ExecuteSilent(L"cmd.exe /c " + cmd);
    }

    inline bool ExecutePowerShell(const std::wstring& cmd)
    {
        return ExecuteSilent(L"powershell.exe -WindowStyle Hidden -Command \"" + cmd + L"\"");
    }
}
