#pragma once
#ifndef TPM_BYPASS_H
#define TPM_BYPASS_H

#include <Uefi.h>
#include <IndustryStandard/Acpi.h>
#include <Protocol/AcpiTable.h>
#include "config.h"

#ifdef __cplusplus
extern "C" {
#endif

#pragma pack(push, 1)

typedef struct {
    EFI_ACPI_DESCRIPTION_HEADER Header;
    UINT16 PlatformClass;
    UINT32 Reserved;
    UINT64 AddressOfControlArea;
    UINT32 StartMethod;
    UINT8  StartMethodParameters[12];
    UINT32 LAML;
    UINT64 LASA;
} EFI_ACPI_TPM2_TABLE;

typedef struct {
    EFI_ACPI_DESCRIPTION_HEADER Header;
    UINT8 AmlCode[128];
} EFI_ACPI_SSDT_TABLE;

#pragma pack(pop)

VOID TpmBypass_CalculateAcpiChecksum(EFI_ACPI_DESCRIPTION_HEADER* Table);
EFI_STATUS TpmBypass_InjectTpm2(VOID);
EFI_STATUS TpmBypass_InjectSsdt(VOID);
EFI_STATUS TpmBypass_InstallAll(BOOLEAN* OutTpmSuccess, BOOLEAN* OutSsdtSuccess);

#ifdef __cplusplus
}
#endif

#endif
