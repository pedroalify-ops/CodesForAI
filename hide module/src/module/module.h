#pragma once
#include <Windows.h>

namespace Module
{
	bool Create(DWORD process_id, uintptr_t* base);
	bool Hide(DWORD process_id, uintptr_t base);
}
