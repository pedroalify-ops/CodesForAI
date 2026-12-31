#include "write.h"
#include "../core/handlers/cr3.h"
#include "../core/handlers/ioctl_codes.h"
#include "../core/helper/helper.h"

NTSTATUS Write::write(PVOID target_address, PVOID buffer, SIZE_T size, SIZE_T* bytes_read)
{
	SPOOF_FUNC;

	if (!target_address || !buffer || !bytes_read)
		return STATUS_INVALID_PARAMETER;

	if (size == 0 || size > PAGE_SIZE)
		return STATUS_INVALID_PARAMETER;

	PHYSICAL_ADDRESS AddrToWrite = { 0 };
	AddrToWrite.QuadPart = LONGLONG(target_address);

	PVOID pmapped_mem = ud_spoof(MmMapIoSpaceEx)(AddrToWrite, size, PAGE_READWRITE);

	if (!pmapped_mem)
		return STATUS_UNSUCCESSFUL;

	Helper::custom_Memcpy(pmapped_mem, buffer, size);

	*bytes_read = size;
	ud_spoof(MmUnmapIoSpace)(pmapped_mem, size);
	return STATUS_SUCCESS;
}

NTSTATUS Write::WriteMemory(WriteStruct x) {
	SPOOF_FUNC;

	if (!x || !x->process_id)
		return STATUS_INVALID_PARAMETER;

	if (!struc::SavedCr3)
		return STATUS_UNSUCCESSFUL;

	if (x->size == 0 || x->size > PAGE_SIZE)
		return STATUS_INVALID_PARAMETER;

	SIZE_T this_offset = 0;
	SIZE_T total_size = x->size;

	INT64 physical_address = Helper::translate_linear(struc::SavedCr3, (ULONG64)x->address + this_offset);
	if (!physical_address)
		return STATUS_UNSUCCESSFUL;

	ULONG64 final_size = Helper::find_min(PAGE_SIZE - (physical_address & 0xFFF), total_size);
	SIZE_T bytes_trough = 0;

	return write(PVOID(physical_address), (PVOID)((ULONG64)x->buffer + this_offset), final_size, &bytes_trough);
}