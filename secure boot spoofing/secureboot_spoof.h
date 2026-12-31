#pragma once
#ifndef SECUREBOOT_SPOOF_H
#define SECUREBOOT_SPOOF_H

#include <Uefi.h>
#include <Guid/GlobalVariable.h>
#include "config.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SPOOF_VAR_ATTR (EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS)

BOOLEAN SecureBootSpoof_HandleGetVariable(
    IN  CHAR16*   VariableName,
    IN  EFI_GUID* VendorGuid,
    OUT UINT32*   Attributes,
    IN OUT UINTN* DataSize,
    OUT VOID*     Data,
    OUT EFI_STATUS* OutStatus
);

#ifdef __cplusplus
}
#endif

#endif
