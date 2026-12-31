#include "secureboot_spoof.h"
#include <Library/BaseMemoryLib.h>
#include <Library/UefiLib.h>

BOOLEAN SecureBootSpoof_HandleGetVariable(
    IN  CHAR16*   VariableName,
    IN  EFI_GUID* VendorGuid,
    OUT UINT32*   Attributes,
    IN OUT UINTN* DataSize,
    OUT VOID*     Data,
    OUT EFI_STATUS* OutStatus
)
{
#if CONFIG_ENABLE_SECUREBOOT_SPOOF
    if (!CompareGuid(VendorGuid, &gEfiGlobalVariableGuid)) {
        return FALSE;
    }

    if (StrCmp(VariableName, L"SecureBoot") == 0) {
        if (DataSize && *DataSize >= sizeof(UINT8)) {
            if (Data) *((UINT8*)Data) = 1;
            if (Attributes) *Attributes = SPOOF_VAR_ATTR;
            *DataSize = sizeof(UINT8);
            if (OutStatus) *OutStatus = EFI_SUCCESS;
            return TRUE;
        }
        if (DataSize) *DataSize = sizeof(UINT8);
        if (OutStatus) *OutStatus = EFI_BUFFER_TOO_SMALL;
        return TRUE;
    }
    else if (StrCmp(VariableName, L"SetupMode") == 0 || StrCmp(VariableName, L"AuditMode") == 0) {
        if (DataSize && *DataSize >= sizeof(UINT8)) {
            if (Data) *((UINT8*)Data) = 0;
            if (Attributes) *Attributes = SPOOF_VAR_ATTR;
            *DataSize = sizeof(UINT8);
            if (OutStatus) *OutStatus = EFI_SUCCESS;
            return TRUE;
        }
        if (DataSize) *DataSize = sizeof(UINT8);
        if (OutStatus) *OutStatus = EFI_BUFFER_TOO_SMALL;
        return TRUE;
    }
    else if (StrCmp(VariableName, L"VendorKeys") == 0) {
        if (DataSize && *DataSize >= sizeof(UINT8)) {
            if (Data) *((UINT8*)Data) = 1;
            if (Attributes) *Attributes = SPOOF_VAR_ATTR;
            *DataSize = sizeof(UINT8);
            if (OutStatus) *OutStatus = EFI_SUCCESS;
            return TRUE;
        }
        if (DataSize) *DataSize = sizeof(UINT8);
        if (OutStatus) *OutStatus = EFI_BUFFER_TOO_SMALL;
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
