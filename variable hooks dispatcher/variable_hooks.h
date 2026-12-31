#pragma once
#ifndef VARIABLE_HOOKS_H
#define VARIABLE_HOOKS_H

#include <Uefi.h>

#ifdef __cplusplus
extern "C" {
#endif

EFI_GET_VARIABLE VariableHooks_GetOriginalGetVariable(VOID);

VOID VariableHooks_Install(VOID);

VOID VariableHooks_ConvertPointers(VOID);

EFI_STATUS EFIAPI Hooked_GetVariable(
    IN  CHAR16*   VariableName,
    IN  EFI_GUID* VendorGuid,
    OUT UINT32*   Attributes,
    IN OUT UINTN* DataSize,
    OUT VOID*     Data
);

#ifdef __cplusplus
}
#endif

#endif
