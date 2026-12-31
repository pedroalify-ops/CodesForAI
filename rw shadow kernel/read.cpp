#include "read.h"

NTSTATUS Read::read(PVOID target_address, PVOID buffer, SIZE_T size, SIZE_T* bytes_read) {
	SPOOF_FUNC;

	if (!target_address || !buffer || !bytes_read) {
		return STATUS_INVALID_PARAMETER;
	}

	if (size == 0) {
		*bytes_read = 0;
		return STATUS_SUCCESS;
	}

	MM_COPY_ADDRESS to_read = { 0 };
	to_read.PhysicalAddress.QuadPart = (LONGLONG)target_address;

	NTSTATUS status = ud_spoof(MmCopyMemory)(buffer, to_read, size, MM_COPY_MEMORY_PHYSICAL, bytes_read);
	if (!NT_SUCCESS(status)) {
		return status;
	}

	if (*bytes_read > size) {
		*bytes_read = size;
	}

	return STATUS_SUCCESS;
}

NTSTATUS Read2(PVOID target_address, PVOID buffer, SIZE_T size, SIZE_T* bytes_read) {
	SPOOF_FUNC;

	if (!target_address || !buffer || !bytes_read) {
		return STATUS_INVALID_PARAMETER;
	}

	PHYSICAL_ADDRESS AddrToWrite = { 0 };
	AddrToWrite.QuadPart = LONGLONG(target_address);

	PVOID pmapped_mem = ud_spoof(MmMapIoSpaceEx)(AddrToWrite, size, PAGE_READWRITE);
	if (!pmapped_mem) {
		return STATUS_UNSUCCESSFUL;
	}

	SIZE_T bytes_to_copy = min(size, PAGE_SIZE);

	Helper::custom_Memcpy(buffer, pmapped_mem, bytes_to_copy);

	*bytes_read = bytes_to_copy;
	ud_spoof(MmUnmapIoSpace)(pmapped_mem, size);

	return STATUS_SUCCESS;
}

NTSTATUS Read::ReadMemory(ReadStruct x) {
	SPOOF_FUNC;

	if (!x || !x->process_id || !struc::SavedCr3) {
		return STATUS_INVALID_PARAMETER;
	}

	if (x->size == 0 || x->size > PAGE_SIZE) {
		return STATUS_INVALID_PARAMETER;
	}

	SIZE_T this_offset = 0;
	SIZE_T total_size = x->size;

	INT64 physical_address = Helper::translate_linear(struc::SavedCr3, (ULONG64)x->address + this_offset);
	if (physical_address <= 0) {
		return STATUS_UNSUCCESSFUL;
	}

	ULONG64 final_size = Helper::find_min(PAGE_SIZE - (physical_address & 0xFFF), total_size);
	if (final_size == 0) {
		return STATUS_UNSUCCESSFUL;
	}

	SIZE_T bytes_trough = 0;
	NTSTATUS status = Read2(PVOID(physical_address), (PVOID)((ULONG64)x->buffer + this_offset), final_size, &bytes_trough);
	if (!NT_SUCCESS(status)) {
		return status;
	}

	return STATUS_SUCCESS;
}