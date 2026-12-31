#include "helper.h"

bool Helper::ReadMemory(HANDLE process, uintptr_t address, void* buffer, SIZE_T size)
{
	SIZE_T read = 0;

	if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), buffer, size, &read))
		return false;

	return read == size;
}

bool Helper::WriteMemory(HANDLE process, uintptr_t address, const void* buffer, SIZE_T size)
{
	SIZE_T written = 0;

	if (!WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), buffer, size, &written))
		return false;

	return written == size;
}
