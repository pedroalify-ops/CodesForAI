#include "module.h"
#include "../core/structs/structs.h"
#include "../core/helper/helper.h"
#include <TlHelp32.h>
#include <string.h>
#include <wchar.h>
#include <vector>

typedef NTSTATUS(NTAPI* query_information_process_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static bool find_ldr_entry(HANDLE process, uintptr_t ldr_address, uintptr_t base, uintptr_t* entry_address)
{
	PEB_LDR_DATA_USER ldr;
	if (!Helper::ReadMemory(process, ldr_address, &ldr, sizeof(ldr)))
		return false;

	uintptr_t head = ldr_address + offsetof(PEB_LDR_DATA_USER, InLoadOrderModuleList);
	uintptr_t cursor = reinterpret_cast<uintptr_t>(ldr.InLoadOrderModuleList.Flink);

	for (int i = 0; i < 512 && cursor && cursor != head; i++)
	{
		LDR_ENTRY_USER entry;
		if (!Helper::ReadMemory(process, cursor, &entry, sizeof(entry)))
			return false;

		if (reinterpret_cast<uintptr_t>(entry.DllBase) == base)
		{
			*entry_address = cursor;
			return true;
		}

		cursor = reinterpret_cast<uintptr_t>(entry.InLoadOrderModuleList.Flink);
	}

	return false;
}

static bool read_file(const wchar_t* path, std::vector<unsigned char>& out)
{
	HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
	if (file == INVALID_HANDLE_VALUE)
		return false;

	DWORD size = GetFileSize(file, NULL);
	if (size == INVALID_FILE_SIZE)
	{
		CloseHandle(file);
		return false;
	}

	out.resize(size);

	DWORD read = 0;
	bool ok = ReadFile(file, out.data(), size, &read, NULL) && read == size;

	CloseHandle(file);
	return ok;
}

static bool apply_relocations(std::vector<unsigned char>& image, uintptr_t remote)
{
	auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image.data());
	auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(image.data() + dos->e_lfanew);
	auto& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];

	if (!directory.VirtualAddress)
		return remote == nt->OptionalHeader.ImageBase;

	ULONGLONG delta = static_cast<ULONGLONG>(remote) - static_cast<ULONGLONG>(nt->OptionalHeader.ImageBase);
	auto block = reinterpret_cast<IMAGE_BASE_RELOCATION*>(image.data() + directory.VirtualAddress);
	auto end = reinterpret_cast<IMAGE_BASE_RELOCATION*>(image.data() + directory.VirtualAddress + directory.Size);

	while (block < end && block->SizeOfBlock)
	{
		auto entries = reinterpret_cast<USHORT*>(block + 1);
		size_t count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(USHORT);

		for (size_t i = 0; i < count; i++)
		{
			if ((entries[i] >> 12) == IMAGE_REL_BASED_DIR64)
			{
				USHORT offset = entries[i] & 0xFFF;
				*reinterpret_cast<ULONGLONG*>(image.data() + block->VirtualAddress + offset) += delta;
			}
		}

		block = reinterpret_cast<IMAGE_BASE_RELOCATION*>(reinterpret_cast<unsigned char*>(block) + block->SizeOfBlock);
	}

	return true;
}

static bool resolve_imports(std::vector<unsigned char>& image)
{
	auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image.data());
	auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(image.data() + dos->e_lfanew);
	auto& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

	if (!directory.VirtualAddress)
		return true;

	auto descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image.data() + directory.VirtualAddress);

	for (; descriptor->Name; descriptor++)
	{
		HMODULE library = LoadLibraryA(reinterpret_cast<const char*>(image.data() + descriptor->Name));
		if (!library)
			return false;

		auto first = descriptor->OriginalFirstThunk ? descriptor->OriginalFirstThunk : descriptor->FirstThunk;
		auto thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(image.data() + first);
		auto iat = reinterpret_cast<IMAGE_THUNK_DATA64*>(image.data() + descriptor->FirstThunk);

		for (; thunk->u1.AddressOfData; thunk++, iat++)
		{
			FARPROC address = NULL;

			if (IMAGE_SNAP_BY_ORDINAL64(thunk->u1.Ordinal))
				address = GetProcAddress(library, reinterpret_cast<const char*>(IMAGE_ORDINAL64(thunk->u1.Ordinal)));
			else
			{
				auto import = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(image.data() + thunk->u1.AddressOfData);
				address = GetProcAddress(library, import->Name);
			}

			if (!address)
				return false;

			iat->u1.Function = reinterpret_cast<ULONGLONG>(address);
		}
	}

	return true;
}

bool Module::Create(DWORD process_id, uintptr_t* base)
{
	wchar_t dll[MAX_PATH];
	ZeroMemory(dll, sizeof(dll));

	if (!GetModuleFileNameW(NULL, dll, MAX_PATH))
		return false;

	wchar_t* slash = wcsrchr(dll, L'\\');
	if (!slash)
		return false;

	const wchar_t* payload = L"payload.dll";
	if (wcslen(dll) + 1 + wcslen(payload) + 1 > MAX_PATH)
		return false;

	slash[1] = L'\0';
	wcscpy_s(slash + 1, MAX_PATH - static_cast<size_t>(slash + 1 - dll), payload);

	std::vector<unsigned char> file;
	if (!read_file(dll, file))
		return false;

	if (file.size() < sizeof(IMAGE_DOS_HEADER))
		return false;

	auto file_dos = reinterpret_cast<IMAGE_DOS_HEADER*>(file.data());
	if (file_dos->e_magic != IMAGE_DOS_SIGNATURE)
		return false;

	auto file_nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(file.data() + file_dos->e_lfanew);
	if (file_nt->Signature != IMAGE_NT_SIGNATURE || file_nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64)
		return false;

	size_t image_size = file_nt->OptionalHeader.SizeOfImage;
	if (!image_size || file_nt->OptionalHeader.SizeOfHeaders > file.size())
		return false;

	HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, process_id);
	if (!process)
		return false;

	void* remote = VirtualAllocEx(process, NULL, image_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if (!remote)
	{
		CloseHandle(process);
		return false;
	}

	std::vector<unsigned char> image(image_size, 0);
	memcpy(image.data(), file.data(), file_nt->OptionalHeader.SizeOfHeaders);

	auto section = IMAGE_FIRST_SECTION(file_nt);
	for (USHORT i = 0; i < file_nt->FileHeader.NumberOfSections; i++)
	{
		if (!section[i].SizeOfRawData)
			continue;

		if (static_cast<size_t>(section[i].PointerToRawData) + section[i].SizeOfRawData > file.size())
		{
			VirtualFreeEx(process, remote, 0, MEM_RELEASE);
			CloseHandle(process);
			return false;
		}

		memcpy(image.data() + section[i].VirtualAddress, file.data() + section[i].PointerToRawData, section[i].SizeOfRawData);
	}

	if (!apply_relocations(image, reinterpret_cast<uintptr_t>(remote)) || !resolve_imports(image))
	{
		VirtualFreeEx(process, remote, 0, MEM_RELEASE);
		CloseHandle(process);
		return false;
	}

	SIZE_T written = 0;
	if (!WriteProcessMemory(process, remote, image.data(), image_size, &written) || written != image_size)
	{
		VirtualFreeEx(process, remote, 0, MEM_RELEASE);
		CloseHandle(process);
		return false;
	}

	DWORD old = 0;
	VirtualProtectEx(process, remote, file_nt->OptionalHeader.SizeOfHeaders, PAGE_READONLY, &old);

	for (USHORT i = 0; i < file_nt->FileHeader.NumberOfSections; i++)
	{
		if (!section[i].Misc.VirtualSize)
			continue;

		DWORD protect = PAGE_READONLY;

		if (section[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)
			protect = (section[i].Characteristics & IMAGE_SCN_MEM_WRITE) ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
		else if (section[i].Characteristics & IMAGE_SCN_MEM_WRITE)
			protect = PAGE_READWRITE;

		VirtualProtectEx(process, reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(remote) + section[i].VirtualAddress), section[i].Misc.VirtualSize, protect, &old);
	}

	unsigned char stub[20] = {
		0x45, 0x31, 0xC0,
		0xBA, 0x01, 0x00, 0x00, 0x00,
		0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xFF, 0xE0
	};

	uintptr_t entry = reinterpret_cast<uintptr_t>(remote) + file_nt->OptionalHeader.AddressOfEntryPoint;
	memcpy(stub + 10, &entry, sizeof(entry));

	void* remote_stub = VirtualAllocEx(process, NULL, sizeof(stub), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (!remote_stub)
	{
		VirtualFreeEx(process, remote, 0, MEM_RELEASE);
		CloseHandle(process);
		return false;
	}

	if (!WriteProcessMemory(process, remote_stub, stub, sizeof(stub), NULL))
	{
		VirtualFreeEx(process, remote_stub, 0, MEM_RELEASE);
		VirtualFreeEx(process, remote, 0, MEM_RELEASE);
		CloseHandle(process);
		return false;
	}

	FlushInstructionCache(process, remote, image_size);

	HANDLE thread = CreateRemoteThread(process, NULL, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(remote_stub), remote, 0, NULL);
	if (!thread)
	{
		VirtualFreeEx(process, remote_stub, 0, MEM_RELEASE);
		VirtualFreeEx(process, remote, 0, MEM_RELEASE);
		CloseHandle(process);
		return false;
	}

	WaitForSingleObject(thread, 15000);

	DWORD attached = 0;
	GetExitCodeThread(thread, &attached);

	CloseHandle(thread);
	VirtualFreeEx(process, remote_stub, 0, MEM_RELEASE);
	CloseHandle(process);

	if (!attached)
	{
		HANDLE cleanup_process = OpenProcess(PROCESS_VM_OPERATION, FALSE, process_id);
		if (cleanup_process)
		{
			VirtualFreeEx(cleanup_process, remote, 0, MEM_RELEASE);
			CloseHandle(cleanup_process);
		}
		return false;
	}

	*base = reinterpret_cast<uintptr_t>(remote);
	return true;
}

bool Module::Hide(DWORD process_id, uintptr_t base)
{
	auto query_information_process = reinterpret_cast<query_information_process_t>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
	if (!query_information_process)
		return false;

	HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process_id);
	if (!process)
		return false;

	PROCESS_BASIC_INFORMATION pbi;
	ZeroMemory(&pbi, sizeof(pbi));

	if (!NT_SUCCESS(query_information_process(process, 0, &pbi, sizeof(pbi), NULL)) || !pbi.PebBaseAddress)
	{
		CloseHandle(process);
		return false;
	}

	PEB_USER peb;
	if (!Helper::ReadMemory(process, reinterpret_cast<uintptr_t>(pbi.PebBaseAddress), &peb, sizeof(peb)) || !peb.Ldr)
	{
		CloseHandle(process);
		return false;
	}

	uintptr_t entry = 0;
	bool in_peb = find_ldr_entry(process, reinterpret_cast<uintptr_t>(peb.Ldr), base, &entry);

	CloseHandle(process);

	if (in_peb)
		return false;

	HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, process_id);
	if (snap == INVALID_HANDLE_VALUE)
		return false;

	MODULEENTRY32W mod;
	mod.dwSize = sizeof(mod);

	bool listed = false;

	if (Module32FirstW(snap, &mod))
	{
		do
		{
			if (reinterpret_cast<uintptr_t>(mod.modBaseAddr) == base)
			{
				listed = true;
				break;
			}
		} while (Module32NextW(snap, &mod));
	}

	CloseHandle(snap);
	return !listed;
}
