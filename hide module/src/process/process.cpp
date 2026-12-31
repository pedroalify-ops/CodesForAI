#include "process.h"
#include <TlHelp32.h>

DWORD Process::Find(const wchar_t* name)
{
	HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (snap == INVALID_HANDLE_VALUE)
		return 0;

	PROCESSENTRY32W entry;
	entry.dwSize = sizeof(entry);

	DWORD pid = 0;

	if (Process32FirstW(snap, &entry))
	{
		do
		{
			if (_wcsicmp(entry.szExeFile, name) == 0)
			{
				pid = entry.th32ProcessID;
				break;
			}
		} while (Process32NextW(snap, &entry));
	}

	CloseHandle(snap);
	return pid;
}

bool Process::Start(const wchar_t* name)
{
	STARTUPINFOW startup;
	PROCESS_INFORMATION info;

	ZeroMemory(&startup, sizeof(startup));
	ZeroMemory(&info, sizeof(info));
	startup.cb = sizeof(startup);

	if (!CreateProcessW(name, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &info))
		return false;

	CloseHandle(info.hThread);
	CloseHandle(info.hProcess);

	return true;
}
