#pragma once
#include "stdafx/stdafx.hpp"
#include "tools/tools.hpp"

enum class HuntTarget : unsigned char { Process = 0, Service = 1 };

extern "C" NTSTATUS __stdcall NtCreateThreadEx(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);

struct PayloadContext
{
	using alloc_fn = HINSTANCE(WINAPI*)(const char*);
	using resolve_fn = FARPROC(WINAPI*)(HMODULE, LPCSTR);
	using seh_register_fn = BOOL(WINAPIV*)(PRUNTIME_FUNCTION, DWORD, DWORD64);
	using entrypoint_fn = BOOL(WINAPI*)(void*, DWORD, void*);

	BYTE* alloc_base;
	HINSTANCE mod_handle;
	
	alloc_fn pLoadLibraryA;
	resolve_fn pGetProcAddress;
	seh_register_fn pRtlAddFunctionTable;
	
	DWORD call_flags;
	LPVOID ret_ptr;
	BOOL enable_seh;
};

struct kernel_mapper
{
public:
	static auto allocate_routine(const std::string& path_loader) -> void;
	static auto jmp_routine(const std::wstring& path_loader, HuntTarget jmp_type) -> void;
	static auto push_module(HANDLE push_handle, BYTE* mov_src, SIZE_T size_block, DWORD call_flags = DLL_PROCESS_ATTACH, LPVOID ret_ptr = 0) -> bool;
	static auto jmp_entry(PayloadContext* push_data) -> void;
};