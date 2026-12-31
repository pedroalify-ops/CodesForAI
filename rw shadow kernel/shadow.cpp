#include "shadow.h"
#include "../core/helper/helper.h"
#include "../core/handlers/cr3.h"

extern "C" NTKERNELAPI PVOID NTAPI MmGetSystemRoutineAddress(PUNICODE_STRING SystemRoutineName);

typedef PMDL(*MmAllocatePagesForMdlEx_t)(
	PHYSICAL_ADDRESS LowAddress,
	PHYSICAL_ADDRESS HighAddress,
	PHYSICAL_ADDRESS SkipBytes,
	SIZE_T TotalBytes,
	MEMORY_CACHING_TYPE CacheType,
	ULONG Flags
	);

typedef PVOID(*MmMapLockedPagesSpecifyCache_t)(
	PMDL MemoryDescriptorList,
	KPROCESSOR_MODE AccessMode,
	MEMORY_CACHING_TYPE CacheType,
	PVOID RequestedAddress,
	ULONG BugCheckOnFailure,
	ULONG Priority
	);

typedef VOID(*MmUnmapLockedPages_t)(PVOID BaseAddress, PMDL MemoryDescriptorList);
typedef VOID(*MmFreePagesFromMdl_t)(PMDL MemoryDescriptorList);
typedef VOID(*IoFreeMdl_t)(PMDL Mdl);

static MmAllocatePagesForMdlEx_t pMmAllocatePagesForMdlEx = nullptr;
static MmMapLockedPagesSpecifyCache_t pMmMapLockedPagesSpecifyCache = nullptr;
static MmUnmapLockedPages_t pMmUnmapLockedPages = nullptr;
static MmFreePagesFromMdl_t pMmFreePagesFromMdl = nullptr;
static IoFreeMdl_t pIoFreeMdl = nullptr;

static BOOLEAN g_ShadowInitialized = FALSE;
static KSPIN_LOCK g_ShadowLock = { 0 };

static BOOLEAN InitShadowRoutines()
{
	if (g_ShadowInitialized)
		return TRUE;

	UNICODE_STRING nameAlloc = RTL_CONSTANT_STRING(L"MmAllocatePagesForMdlEx");
	UNICODE_STRING nameMap = RTL_CONSTANT_STRING(L"MmMapLockedPagesSpecifyCache");
	UNICODE_STRING nameUnmap = RTL_CONSTANT_STRING(L"MmUnmapLockedPages");
	UNICODE_STRING nameFree = RTL_CONSTANT_STRING(L"MmFreePagesFromMdl");
	UNICODE_STRING nameIoFree = RTL_CONSTANT_STRING(L"IoFreeMdl");

	pMmAllocatePagesForMdlEx = (MmAllocatePagesForMdlEx_t)ud_spoof(MmGetSystemRoutineAddress)(&nameAlloc);
	pMmMapLockedPagesSpecifyCache = (MmMapLockedPagesSpecifyCache_t)ud_spoof(MmGetSystemRoutineAddress)(&nameMap);
	pMmUnmapLockedPages = (MmUnmapLockedPages_t)ud_spoof(MmGetSystemRoutineAddress)(&nameUnmap);
	pMmFreePagesFromMdl = (MmFreePagesFromMdl_t)ud_spoof(MmGetSystemRoutineAddress)(&nameFree);
	pIoFreeMdl = (IoFreeMdl_t)ud_spoof(MmGetSystemRoutineAddress)(&nameIoFree);

	if (!pMmAllocatePagesForMdlEx || !pMmMapLockedPagesSpecifyCache ||
		!pMmUnmapLockedPages || !pMmFreePagesFromMdl || !pIoFreeMdl)
		return FALSE;

	g_ShadowInitialized = TRUE;
	return TRUE;
}

static NTSTATUS ShadowPhysicalCopy(PVOID PhysicalAddress, PVOID Buffer, SIZE_T Size, BOOLEAN IsWrite)
{
	SPOOF_FUNC;

	if (!InitShadowRoutines())
		return STATUS_PROCEDURE_NOT_FOUND;

	if (Size == 0 || Size > PAGE_SIZE)
		return STATUS_INVALID_PARAMETER;

	PHYSICAL_ADDRESS lowAddr = { 0 };
	PHYSICAL_ADDRESS highAddr = { 0 };
	PHYSICAL_ADDRESS skipBytes = { 0 };

	highAddr.QuadPart = MAXLONGLONG;

	PMDL mdl = pMmAllocatePagesForMdlEx(lowAddr, highAddr, skipBytes, Size, MmNonCached, 0);
	if (!mdl)
		return STATUS_INSUFFICIENT_RESOURCES;


	PFN_NUMBER targetPfn = (PFN_NUMBER)((ULONG64)PhysicalAddress >> PAGE_SHIFT);
	ULONG pageOffset = (ULONG)((ULONG64)PhysicalAddress & (PAGE_SIZE - 1));

	MmGetMdlPfnArray(mdl)[0] = targetPfn;

	PVOID mapped = pMmMapLockedPagesSpecifyCache(mdl, KernelMode, MmNonCached, nullptr, FALSE, NormalPagePriority);
	if (!mapped)
	{
		pMmFreePagesFromMdl(mdl);
		pIoFreeMdl(mdl);
		return STATUS_UNSUCCESSFUL;
	}

	PUCHAR accessPtr = (PUCHAR)mapped + pageOffset;

	if (IsWrite)
	{
		RtlCopyMemory(accessPtr, Buffer, Size);
	}
	else
	{
		RtlCopyMemory(Buffer, accessPtr, Size);
	}

	pMmUnmapLockedPages(mapped, mdl);
	pMmFreePagesFromMdl(mdl);
	pIoFreeMdl(mdl);

	return STATUS_SUCCESS;
}

NTSTATUS Shadow::ShadowRead(ReadStruct x)
{
	SPOOF_FUNC;

	if (!x || !x->process_id || !struc::SavedCr3)
		return STATUS_INVALID_PARAMETER;

	if (x->size == 0 || x->size > PAGE_SIZE)
		return STATUS_INVALID_PARAMETER;

	INT64 physical_address = Helper::translate_linear(struc::SavedCr3, (ULONG64)x->address);
	if (physical_address <= 0)
		return STATUS_UNSUCCESSFUL;

	ULONG64 final_size = Helper::find_min(PAGE_SIZE - (physical_address & 0xFFF), x->size);
	if (final_size == 0)
		return STATUS_UNSUCCESSFUL;

	return ShadowPhysicalCopy(PVOID(physical_address), (PVOID)((ULONG64)x->buffer), final_size, FALSE);
}

NTSTATUS Shadow::ShadowWrite(WriteStruct x)
{
	SPOOF_FUNC;

	if (!x || !x->process_id || !struc::SavedCr3)
		return STATUS_INVALID_PARAMETER;

	if (x->size == 0 || x->size > PAGE_SIZE)
		return STATUS_INVALID_PARAMETER;

	INT64 physical_address = Helper::translate_linear(struc::SavedCr3, (ULONG64)x->address);
	if (physical_address <= 0)
		return STATUS_UNSUCCESSFUL;

	ULONG64 final_size = Helper::find_min(PAGE_SIZE - (physical_address & 0xFFF), x->size);
	if (final_size == 0)
		return STATUS_UNSUCCESSFUL;

	return ShadowPhysicalCopy(PVOID(physical_address), (PVOID)((ULONG64)x->buffer), final_size, TRUE);
}