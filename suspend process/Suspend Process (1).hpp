#pragma once

#include <windows.h>
#include <tlhelp32.h>
#include <string>

namespace Process
{
    inline bool SuspendByName(const std::wstring& name)
    {
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) return false;

        PROCESSENTRY32W pe{sizeof(pe)};
        bool found = false;

        if (Process32FirstW(hSnapshot, &pe))
        {
            do
            {
                if (_wcsicmp(pe.szExeFile, name.c_str()) == 0)
                {
                    HANDLE hThreadSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
                    if (hThreadSnapshot != INVALID_HANDLE_VALUE)
                    {
                        THREADENTRY32 te{sizeof(te)};
                        if (Thread32First(hThreadSnapshot, &te))
                        {
                            do
                            {
                                if (te.th32OwnerProcessID == pe.th32ProcessID)
                                {
                                    HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                                    if (hThread)
                                    {
                                        SuspendThread(hThread);
                                        CloseHandle(hThread);
                                        found = true;
                                    }
                                }
                            } while (Thread32Next(hThreadSnapshot, &te));
                        }
                        CloseHandle(hThreadSnapshot);
                    }
                }
            } while (Process32NextW(hSnapshot, &pe));
        }

        CloseHandle(hSnapshot);
        return found;
    }

    inline bool ResumeByName(const std::wstring& name)
    {
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) return false;

        PROCESSENTRY32W pe{sizeof(pe)};
        bool found = false;

        if (Process32FirstW(hSnapshot, &pe))
        {
            do
            {
                if (_wcsicmp(pe.szExeFile, name.c_str()) == 0)
                {
                    HANDLE hThreadSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
                    if (hThreadSnapshot != INVALID_HANDLE_VALUE)
                    {
                        THREADENTRY32 te{sizeof(te)};
                        if (Thread32First(hThreadSnapshot, &te))
                        {
                            do
                            {
                                if (te.th32OwnerProcessID == pe.th32ProcessID)
                                {
                                    HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                                    if (hThread)
                                    {
                                        ResumeThread(hThread);
                                        CloseHandle(hThread);
                                        found = true;
                                    }
                                }
                            } while (Thread32Next(hThreadSnapshot, &te));
                        }
                        CloseHandle(hThreadSnapshot);
                    }
                }
            } while (Process32NextW(hSnapshot, &pe));
        }

        CloseHandle(hSnapshot);
        return found;
    }

    inline bool SuspendByPID(DWORD pid)
    {
        HANDLE hThreadSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hThreadSnapshot == INVALID_HANDLE_VALUE) return false;

        THREADENTRY32 te{sizeof(te)};
        bool found = false;

        if (Thread32First(hThreadSnapshot, &te))
        {
            do
            {
                if (te.th32OwnerProcessID == pid)
                {
                    HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                    if (hThread)
                    {
                        SuspendThread(hThread);
                        CloseHandle(hThread);
                        found = true;
                    }
                }
            } while (Thread32Next(hThreadSnapshot, &te));
        }

        CloseHandle(hThreadSnapshot);
        return found;
    }

    inline bool ResumeByPID(DWORD pid)
    {
        HANDLE hThreadSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hThreadSnapshot == INVALID_HANDLE_VALUE) return false;

        THREADENTRY32 te{sizeof(te)};
        bool found = false;

        if (Thread32First(hThreadSnapshot, &te))
        {
            do
            {
                if (te.th32OwnerProcessID == pid)
                {
                    HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                    if (hThread)
                    {
                        ResumeThread(hThread);
                        CloseHandle(hThread);
                        found = true;
                    }
                }
            } while (Thread32Next(hThreadSnapshot, &te));
        }

        CloseHandle(hThreadSnapshot);
        return found;
    }
}
