#include "variable_hooks.h"
#include <Library/UefiRuntimeServicesTableLib.h>
#include "secureboot_spoof.h"
#include "boot_order.h"

static EFI_GET_VARIABLE gOrigGetVariable = NULL;

EFI_GET_VARIABLE VariableHooks_GetOriginalGetVariable(VOID)
{
    return gOrigGetVariable;
}

EFI_STATUS EFIAPI Hooked_GetVariable(
    IN  CHAR16*   VariableName,
    IN  EFI_GUID* VendorGuid,
    OUT UINT32*   Attributes,
    IN OUT UINTN* DataSize,
    OUT VOID*     Data
)
{
    EFI_STATUS SubStatus = EFI_SUCCESS;

    if (BootOrder_HandleGetVariable(VariableName, VendorGuid, Attributes, DataSize, Data, &SubStatus)) {
        return SubStatus;
    }

    if (SecureBootSpoof_HandleGetVariable(VariableName, VendorGuid, Attributes, DataSize, Data, &SubStatus)) {
        return SubStatus;
    }

    if (gOrigGetVariable != NULL) {
        return gOrigGetVariable(VariableName, VendorGuid, Attributes, DataSize, Data);
    }

    return EFI_NOT_FOUND;
}

VOID VariableHooks_Install(VOID)
{
    if (gRT->GetVariable != Hooked_GetVariable) {
        gOrigGetVariable = gRT->GetVariable;
        gRT->GetVariable = Hooked_GetVariable;
    }
}

VOID VariableHooks_ConvertPointers(VOID)
{
    if (gOrigGetVariable != NULL) {
        gRT->ConvertPointer(EFI_OPTIONAL_PTR, (VOID**)&gOrigGetVariable);
    }

    VOID* Hooked_GetVariable_Ptr = (VOID*)Hooked_GetVariable;
    gRT->ConvertPointer(0, &Hooked_GetVariable_Ptr);
    gRT->GetVariable = (EFI_GET_VARIABLE)Hooked_GetVariable_Ptr;
}
