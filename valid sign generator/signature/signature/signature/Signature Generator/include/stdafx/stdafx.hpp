#pragma once

#include <iostream>
#include <cstdlib>
#include <windows.h>
#include <string>
#include <fstream>
#include <shlobj.h>
#include <codecvt>

#include <security/xorstr.hpp>
#include <security/safecall.hpp>

inline LONG WINAPI exception_handler(EXCEPTION_POINTERS* exceptionInfo)
{
	return EXCEPTION_CONTINUE_EXECUTION;
}