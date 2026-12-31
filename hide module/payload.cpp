#include <Windows.h>
#include <cstdio>

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID reserved)
{
	UNREFERENCED_PARAMETER(module);
	UNREFERENCED_PARAMETER(reserved);

	if (reason == DLL_PROCESS_ATTACH)
	{
		AllocConsole();
		SetConsoleTitleW(L"payload");

		char buffer[128];
		sprintf_s(buffer, "[+] payload a correr no notepad (pid %lu)\n", GetCurrentProcessId());

		DWORD written = 0;
		WriteConsoleA(GetStdHandle(STD_OUTPUT_HANDLE), buffer, lstrlenA(buffer), &written, NULL);
	}

	return TRUE;
}
