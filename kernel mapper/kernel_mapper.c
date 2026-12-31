#include "kernel_mapper.h"
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/BaseMemoryLib.h>
#include <intrin.h>
#include "map_driver.h"
#include "variable_hooks.h"
#include "util.h"
#include "driver.h"

VOID* g_kernel_base = NULL;

static EFI_EXIT_BOOT_SERVICES o_ExitBootServices = NULL;
static UINT32 o_Crc32 = 0;
static VOID* AddressInWinload = NULL;
static UINT32(*IoInitSystem)(VOID) = NULL;
static BYTE ioinitsystem_old_bytes[23] = { 0 };

static const BYTE* g_custom_driver_data = NULL;
static UINTN g_custom_driver_size = 0;

VOID KernelMapper_SetCustomPayload(const BYTE* Data, UINTN Size)
{
    g_custom_driver_data = Data;
    g_custom_driver_size = Size;
}

VOID* KernelMapper_GetKernelBase(VOID)
{
    return g_kernel_base;
}

static VOID Hook_IoInitSystem(UINT8* _ioInitSystem, VOID* func)
{
    Copy_Memory(&ioinitsystem_old_bytes, _ioInitSystem, sizeof(ioinitsystem_old_bytes));

    gRT->ConvertPointer(EFI_OPTIONAL_PTR, &func);

    static UINT8 bytecode_template[] = {
        0x48, 0xB8, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
        0x50,
        0x48, 0xB8, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
        0xFF, 0xE0
    };
    Readonly_Copy_Memory(_ioInitSystem, bytecode_template, sizeof(bytecode_template));

    VOID* thunk_address = _ioInitSystem;
    gRT->ConvertPointer(EFI_OPTIONAL_PTR, &thunk_address);
    Readonly_Copy_Memory(_ioInitSystem + 2, &thunk_address, 8);
    Readonly_Copy_Memory(_ioInitSystem + 13, &func, 8);
}

static VOID IoInitSystemHook(VOID)
{
#if CONFIG_ENABLE_DRIVER_MAPPING
    const BYTE* payload = g_custom_driver_data ? g_custom_driver_data : driver_data;
    UINTN payload_size = g_custom_driver_data ? g_custom_driver_size : driver_data_size;

    if (payload != NULL && payload_size > 0) {
        ManualMapDriver(payload, payload_size);
    }
#endif

    Readonly_Copy_Memory((VOID*)IoInitSystem, ioinitsystem_old_bytes, sizeof(ioinitsystem_old_bytes));
}

static EFI_STATUS EFIAPI hk_ExitBootServices(
    IN  EFI_HANDLE ImageHandle,
    IN  UINTN      MapKey
)
{
    gBS->ExitBootServices = o_ExitBootServices;
    gBS->Hdr.CRC32 = o_Crc32;

    AddressInWinload = _ReturnAddress();
    return gBS->ExitBootServices(ImageHandle, MapKey);
}

static VOID EFIAPI NotifySetVirtualAddressMap(EFI_EVENT Event, VOID* Context)
{
    (VOID)Event;
    (VOID)Context;

    VariableHooks_ConvertPointers();

    VOID* winload_base = NULL;
    UINT64 scan_result = 0;

    UINT64 addr = (UINT64)AddressInWinload;
    addr &= ~0xFFFull;
    while (addr > 0) {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)addr;
        if (dos->e_magic == 0x5A4D) {
            PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)(addr + dos->e_lfanew);
            if ((UINT64)dos->e_lfanew < 0x1000 && nt->Signature == 0x00004550) {
                winload_base = (VOID*)addr;
                break;
            }
        }
        addr -= 0x1000;
    }

    if (winload_base != NULL) {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)winload_base;
        PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)((UINT64)winload_base + dos->e_lfanew);
        UINT32 image_size = nt->OptionalHeader.SizeOfImage;
        scan_result = PatternScan(CONFIG_PATTERN_WINLOAD, winload_base, image_size, FALSE);
    }

    if (scan_result != 0) {
        PLOADER_PARAMETER_BLOCK ldr_block = *(PLOADER_PARAMETER_BLOCK*)(*(UINT32*)(scan_result + 0x10) + scan_result + 0x14);
        g_kernel_base = GetModuleFromList(&ldr_block->LoadOrderListHead, L"ntoskrnl.exe")->DllBase;

        UINT64 cr0 = AsmReadCr0();
        AsmWriteCr0(cr0 & ~0x10000ull);

        IoInitSystem = (UINT32(*)(VOID))
            ((BYTE*)PatternScan(CONFIG_PATTERN_IOINITSYSTEM,
            g_kernel_base, 0x1000000, FALSE) + CONFIG_IOINITSYSTEM_OFFSET);

        if ((UINT64)IoInitSystem > CONFIG_IOINITSYSTEM_OFFSET) {
            Hook_IoInitSystem((UINT8*)IoInitSystem, (VOID*)IoInitSystemHook);
        }

        AsmWriteCr0(cr0);
    }

    Set_Memory(&o_ExitBootServices, sizeof(o_ExitBootServices), 0);
    Set_Memory(&AddressInWinload, sizeof(AddressInWinload), 0);
    Set_Memory(&o_Crc32, sizeof(o_Crc32), 0);
    Set_Memory((VOID*)hk_ExitBootServices, 64, 0);
}

EFI_STATUS KernelMapper_Install(VOID)
{
#if CONFIG_ENABLE_DRIVER_MAPPING
    o_ExitBootServices = gBS->ExitBootServices;
    o_Crc32 = gBS->Hdr.CRC32;

    UINT64 cr0 = AsmReadCr0();
    AsmWriteCr0(cr0 & ~0x10000ull);
    gBS->ExitBootServices = hk_ExitBootServices;

    gBS->Hdr.CRC32 = 0;
    gBS->CalculateCrc32(gBS, gBS->Hdr.HeaderSize, &gBS->Hdr.CRC32);

    gRT->Hdr.CRC32 = 0;
    gBS->CalculateCrc32(gRT, gRT->Hdr.HeaderSize, &gRT->Hdr.CRC32);

    AsmWriteCr0(cr0);

    EFI_EVENT event;
    EFI_STATUS status = gBS->CreateEvent(
        EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE,
        TPL_NOTIFY,
        NotifySetVirtualAddressMap,
        NULL,
        &event
    );

    return status;
#else
    return EFI_SUCCESS;
#endif
}
