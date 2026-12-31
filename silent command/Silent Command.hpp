#pragma once

#include <windows.h>
#include <string>

namespace SilentCmd
{
    inline bool Execute(const std::string& cmd)
    {
        STARTUPINFOA si{sizeof(si)};
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;

        PROCESS_INFORMATION pi{};
        std::string fullCmd = "cmd.exe /c " + cmd + " >nul 2>&1";

        char* buf = new char[fullCmd.length() + 1];
        strcpy_s(buf, fullCmd.length() + 1, fullCmd.c_str());

        BOOL result = CreateProcessA(nullptr, buf, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);

        if (result)
        {
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }

        delete[] buf;
        return !!result;
    }

    inline bool ExecuteW(const std::wstring& cmd)
    {
        STARTUPINFOW si{sizeof(si)};
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;

        PROCESS_INFORMATION pi{};
        std::wstring fullCmd = L"cmd.exe /c " + cmd + L" >nul 2>&1";

        wchar_t* buf = new wchar_t[fullCmd.length() + 1];
        wcscpy_s(buf, fullCmd.length() + 1, fullCmd.c_str());

        BOOL result = CreateProcessW(nullptr, buf, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);

        if (result)
        {
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }

        delete[] buf;
        return !!result;
    }

    inline bool ExecutePowerShell(const std::string& ps)
    {
        STARTUPINFOA si{sizeof(si)};
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;

        PROCESS_INFORMATION pi{};
        std::string cmd = "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command \"" + ps + "\"";

        char* buf = new char[cmd.length() + 1];
        strcpy_s(buf, cmd.length() + 1, cmd.c_str());

        BOOL result = CreateProcessA(nullptr, buf, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);

        if (result)
        {
            WaitForSingleObject(pi.hProcess, 10000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }

        delete[] buf;
        return !!result;
    }
}
