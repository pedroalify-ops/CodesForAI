#include "map_driver.h"

static PMDL(*MmAllocatePagesForMdl)(PHYSICAL_ADDRESS LowAddress, PHYSICAL_ADDRESS HighAddress, PHYSICAL_ADDRESS SkipBytes, UINT64 TotalBytes) = NULL;
static PVOID(*MmMapLockedPages)(PMDL MemoryDescriptorList, KPROCESSOR_MODE AccessMode) = NULL;

NTSTATUS ManualMapDriver(const BYTE* ImageBase, UINTN ImageSize)
{
	if (!ImageBase) {
		return STATUS_INVALID_PARAMETER;
	}

#pragma warning (push)
#pragma warning (disable : 4152)
	if (!MmAllocatePagesForMdl) {
		MmAllocatePagesForMdl = (PMDL(*)(PHYSICAL_ADDRESS, PHYSICAL_ADDRESS, PHYSICAL_ADDRESS, UINT64))FindExport(g_kernel_base, "MmAllocatePagesForMdl");
	}
	if (!MmMapLockedPages) {
		MmMapLockedPages = (PVOID(*)(PMDL, KPROCESSOR_MODE))FindExport(g_kernel_base, "MmMapLockedPages");
	}
#pragma warning (pop)

	if (!MmAllocatePagesForMdl || !MmMapLockedPages) {
		return STATUS_NOT_FOUND;
	}

	IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)ImageBase;
	if (dos->e_magic != 0x5A4D) { 
		return STATUS_INVALID_PARAMETER;
	}

	if (ImageSize > 0 && ((UINTN)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > ImageSize)) {
		return STATUS_INVALID_PARAMETER;
	}

	IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(ImageBase + dos->e_lfanew);
	if (nt->Signature != 0x00004550) { 
		return STATUS_INVALID_PARAMETER;
	}

	PMDL mdl = MmAllocatePagesForMdl(0, ~0ull, 0, nt->OptionalHeader.SizeOfImage);
	if (!mdl) {
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	BYTE* AllocationBase = (BYTE*)MmMapLockedPages(mdl, KernelMode);
	if (!AllocationBase) {
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	
	PIMAGE_SECTION_HEADER sec_hdr = (PIMAGE_SECTION_HEADER)((BYTE*)(&nt->FileHeader) + sizeof(IMAGE_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader);
	for (int i = 0; i < nt->FileHeader.NumberOfSections; i++, sec_hdr++) {
		if (sec_hdr->SizeOfRawData > 0) {
			Copy_Memory(AllocationBase + sec_hdr->VirtualAddress, ImageBase + sec_hdr->PointerToRawData, sec_hdr->SizeOfRawData);
		}
	}

	
	PIMAGE_DATA_DIRECTORY import_dir = &nt->OptionalHeader.DataDirectory[1];
	if (import_dir->VirtualAddress && import_dir->Size) {
		for (PIMAGE_IMPORT_DESCRIPTOR desc = (PIMAGE_IMPORT_DESCRIPTOR)(AllocationBase + import_dir->VirtualAddress); desc->LookupTableRVA; ++desc) {
			CHAR16 buffer[260];
			CHAR8* mod_name = (CHAR8*)(AllocationBase + desc->Name);
			for (int i = 0; i < 259 && mod_name[i]; ++i) {
				buffer[i] = (CHAR16)mod_name[i];
				buffer[i + 1] = L'\0';
			}
			PVOID module_base = GetLoadedModuleBase(buffer);
			if (!module_base) {
				continue;
			}

			for (UINT64* lookup_entry = (UINT64*)(AllocationBase + desc->LookupTableRVA), *iat_entry = (UINT64*)(AllocationBase + desc->ImportAddressTable); *lookup_entry; ++lookup_entry, ++iat_entry) {
				if (*lookup_entry & (1ull << 63)) {
					*(PVOID*)iat_entry = FindExportByOrdinal(module_base, (UINT16)(*lookup_entry & 0xFFFF));
				} else {
					*(PVOID*)iat_entry = FindExport(module_base, ((RELOC_NAME_TABLE_ENTRY*)(AllocationBase + (*lookup_entry & 0x7FFFFFFF)))->Name);
				}
			}
		}
	}

	
	INT64 load_delta = (INT64)(AllocationBase - nt->OptionalHeader.ImageBase);
	PIMAGE_DATA_DIRECTORY reloc = &nt->OptionalHeader.DataDirectory[5];
	if (reloc->VirtualAddress && reloc->Size) {
		for (PRELOC_BLOCK_HDR i = (PRELOC_BLOCK_HDR)(AllocationBase + reloc->VirtualAddress); i < (PRELOC_BLOCK_HDR)(AllocationBase + reloc->VirtualAddress + reloc->Size); *(BYTE**)&i += i->BlockSize) {
			for (PRELOC_ENTRY entry = (PRELOC_ENTRY)i + 4; (BYTE*)entry < (BYTE*)i + i->BlockSize; ++entry) {
				if (entry->Type == 0xA) {
					*(UINT64*)(AllocationBase + i->PageRVA + entry->Offset) += load_delta;
				}
			}
		}
	}

	
	sec_hdr = (PIMAGE_SECTION_HEADER)((BYTE*)(&nt->FileHeader) + sizeof(IMAGE_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader);
	for (int i = 0; i < nt->FileHeader.NumberOfSections; i++, sec_hdr++) {
		if (sec_hdr->Characteristics & 0x02000000) { 
			Set_Memory(AllocationBase + sec_hdr->VirtualAddress, sec_hdr->SizeOfRawData, 0x00);
		}
	}

	if (!nt->OptionalHeader.AddressOfEntryPoint) {
		return STATUS_SUCCESS;
	}

	NTSTATUS(*DriverEntry)(DEVICE_OBJECT* DeviceObject, PUNICODE_STRING RegistryPath) =
		(NTSTATUS(*)(DEVICE_OBJECT*, PUNICODE_STRING))(AllocationBase + nt->OptionalHeader.AddressOfEntryPoint);

	return DriverEntry((DEVICE_OBJECT*)0, (PUNICODE_STRING)0);
}

NTSTATUS ManualMapArray(BYTE* bytes)
{
	return ManualMapDriver(bytes, 0);
}