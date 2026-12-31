#pragma once
#ifndef BOOT_ORDER_H
#define BOOT_ORDER_H

#include <Uefi.h>
#include <Guid/GlobalVariable.h>
#include "config.h"

#ifdef __cplusplus
extern "C" {
#endif

EFI_STATUS BootOrder_Backup(VOID);

EFI_STATUS BootOrder_Restore(VOID);

VOID BootOrder_CleanCurrentAndNext(VOID);

VOID BootOrder_ReorderList(UINT16 TargetBootId, UINT16* Order, UINTN Count);

BOOLEAN BootOrder_HandleGetVariable(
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
