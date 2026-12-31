#pragma once
#include <Windows.h>

namespace Helper
{
	bool ReadMemory(HANDLE process, uintptr_t address, void* buffer, SIZE_T size);
	bool WriteMemory(HANDLE process, uintptr_t address, const void* buffer, SIZE_T size);
}
