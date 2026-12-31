#include "boot_order.h"
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/UefiLib.h>
#include "variable_hooks.h"

static UINT16* gOriginalBootOrder = NULL;
static UINTN   gOriginalBootOrderSize = 0;
static UINT16  gTargetBootId = CONFIG_WINDOWS_BOOT_ID;

EFI_STATUS BootOrder_Backup(VOID)
{
    gOriginalBootOrder = NULL;
    gOriginalBootOrderSize = 0;

    EFI_STATUS status = gRT->GetVariable(
        L"BootOrder",
        &gEfiGlobalVariableGuid,
        NULL,
        &gOriginalBootOrderSize,
        NULL
    );

    if (status == EFI_BUFFER_TOO_SMALL && gOriginalBootOrderSize > 0) {
        gOriginalBootOrder = (UINT16*)AllocatePool(gOriginalBootOrderSize);
        if (gOriginalBootOrder != NULL) {
            status = gRT->GetVariable(
                L"BootOrder",
                &gEfiGlobalVariableGuid,
                NULL,
                &gOriginalBootOrderSize,
                gOriginalBootOrder
            );
            if (EFI_ERROR(status)) {
                FreePool(gOriginalBootOrder);
                gOriginalBootOrder = NULL;
                gOriginalBootOrderSize = 0;
                return status;
            }
            return EFI_SUCCESS;
        } else {
            gOriginalBootOrderSize = 0;
            return EFI_OUT_OF_RESOURCES;
        }
    }

    return status;
}

EFI_STATUS BootOrder_Restore(VOID)
{
    EFI_STATUS status = EFI_SUCCESS;

    if (gOriginalBootOrder != NULL && gOriginalBootOrderSize > 0) {
        status = gRT->SetVariable(
            L"BootOrder",
            &gEfiGlobalVariableGuid,
            EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS | EFI_VARIABLE_NON_VOLATILE,
            gOriginalBootOrderSize,
            gOriginalBootOrder
        );
        FreePool(gOriginalBootOrder);
        gOriginalBootOrder = NULL;
        gOriginalBootOrderSize = 0;
    }

    return status;
}

VOID BootOrder_CleanCurrentAndNext(VOID)
{
    gRT->SetVariable(L"BootCurrent", &gEfiGlobalVariableGuid, 0, 0, NULL);
    gRT->SetVariable(L"BootNext", &gEfiGlobalVariableGuid, 0, 0, NULL);
}

VOID BootOrder_ReorderList(UINT16 TargetBootId, UINT16* Order, UINTN Count)
{
    if (!Order || Count == 0) return;

    for (UINTN i = 0; i < Count; i++) {
        if (Order[i] == TargetBootId) {
            UINT16 Temp = Order[0];
            Order[0] = Order[i];
            Order[i] = Temp;
            break;
        }
    }
}

BOOLEAN BootOrder_HandleGetVariable(
    IN  CHAR16*   VariableName,
    IN  EFI_GUID* VendorGuid,
    OUT UINT32*   Attributes,
    IN OUT UINTN* DataSize,
    OUT VOID*     Data,
    OUT EFI_STATUS* OutStatus
)
{
#if CONFIG_ENABLE_BOOTORDER_SPOOF
    if (CompareGuid(VendorGuid, &gEfiGlobalVariableGuid) && StrCmp(VariableName, L"BootOrder") == 0) {
        EFI_STATUS Status = EFI_NOT_FOUND;
        if (VariableHooks_GetOriginalGetVariable()) {
            Status = VariableHooks_GetOriginalGetVariable()(VariableName, VendorGuid, Attributes, DataSize, Data);
        }

        if (Status == EFI_SUCCESS && Data != NULL && DataSize != NULL && *DataSize >= sizeof(UINT16)) {
            UINT16* Order = (UINT16*)Data;
            UINTN Count = *DataSize / sizeof(UINT16);
            BootOrder_ReorderList(gTargetBootId, Order, Count);
        }

        if (OutStatus) *OutStatus = Status;
        return TRUE;
    }
#else
    (VOID)VariableName;
    (VOID)VendorGuid;
    (VOID)Attributes;
    (VOID)DataSize;
    (VOID)Data;
    (VOID)OutStatus;
#endif

    return FALSE;
}
