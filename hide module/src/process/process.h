#pragma once
#include <Windows.h>

namespace Process
{
	DWORD Find(const wchar_t* name);
	bool Start(const wchar_t* name);
}
