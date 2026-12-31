#include "tpm_bypass.h"
#include <Library/UefiBootServicesTableLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/BaseMemoryLib.h>
#include "util.h"

static unsigned char SsdpTpmDevice[] = {
    0x53, 0x53, 0x44, 0x54, 0x4E, 0x00, 0x00, 0x00, 0x02, 0x21, 0x44, 0x45, 0x4C, 0x4C, 0x20, 0x20,
    0x54, 0x50, 0x4D, 0x32, 0x53, 0x53, 0x44, 0x54, 0x01, 0x00, 0x00, 0x00, 0x49, 0x4E, 0x54, 0x4C,
    0x20, 0x03, 0x20, 0x20, 0x10, 0x24, 0x5F, 0x53, 0x42, 0x5F, 0x5B, 0x82, 0x1B, 0x54, 0x50, 0x4D,
    0x5F, 0x08, 0x5F, 0x48, 0x49, 0x44, 0x0D, 0x4D, 0x53, 0x46, 0x54, 0x30, 0x31, 0x30, 0x31, 0x00,
    0x08, 0x5F, 0x53, 0x54, 0x41, 0x0A, 0x0F, 0x08, 0x5F, 0x43, 0x72, 0x53, 0x11, 0x11, 0x0A, 0x0E,
    0x86, 0x09, 0x00, 0x01, 0x00, 0x00, 0xD4, 0xFE, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x79, 0x00
};

VOID TpmBypass_CalculateAcpiChecksum(EFI_ACPI_DESCRIPTION_HEADER* Table)
{
    if (!Table) return;

    UINT8* Ptr = (UINT8*)Table;
    UINT8 Sum = 0;

    Table->Checksum = 0;
    for (UINTN i = 0; i < Table->Length; i++) {
        Sum = (UINT8)(Sum + Ptr[i]);
    }
    Table->Checksum = (UINT8)(256 - Sum);
}

EFI_STATUS TpmBypass_InjectTpm2(VOID)
{
    EFI_STATUS Status;
    EFI_ACPI_TABLE_PROTOCOL* AcpiTableProtocol = NULL;
    UINTN TableKey = 0;
    EFI_ACPI_TPM2_TABLE* TpmTable = NULL;

    Status = gBS->LocateProtocol(&gEfiAcpiTableProtocolGuid, NULL, (VOID**)&AcpiTableProtocol);
    if (EFI_ERROR(Status) || !AcpiTableProtocol) {
        return Status;
    }

    TpmTable = (EFI_ACPI_TPM2_TABLE*)AllocateZeroPool(sizeof(EFI_ACPI_TPM2_TABLE));
    if (!TpmTable) {
        return EFI_OUT_OF_RESOURCES;
    }

    TpmTable->Header.Signature = 0x324D5054;
    TpmTable->Header.Length = sizeof(EFI_ACPI_TPM2_TABLE);
    TpmTable->Header.Revision = 4;

    CopyMem(TpmTable->Header.OemId, CONFIG_TPM_OEM_ID, 6);
    TpmTable->Header.OemTableId = CONFIG_TPM_OEM_TABLE_ID;
    TpmTable->Header.OemRevision = 1;
    TpmTable->Header.CreatorId = CONFIG_TPM_CREATOR_ID;
    TpmTable->Header.CreatorRevision = 1;

    TpmTable->PlatformClass = 0;
    TpmTable->AddressOfControlArea = 0xFED40000;
    TpmTable->StartMethod = 6;

    ZeroMem(TpmTable->StartMethodParameters, sizeof(TpmTable->StartMethodParameters));

    TpmTable->LAML = 0x10000;
    TpmTable->LASA = 0x7F000000;

    TpmBypass_CalculateAcpiChecksum((EFI_ACPI_DESCRIPTION_HEADER*)TpmTable);

    Status = AcpiTableProtocol->InstallAcpiTable(
        AcpiTableProtocol,
        TpmTable,
        TpmTable->Header.Length,
        &TableKey
    );

    FreePool(TpmTable);
    return Status;
}

EFI_STATUS TpmBypass_InjectSsdt(VOID)
{
    EFI_STATUS Status;
    EFI_ACPI_TABLE_PROTOCOL* AcpiTableProtocol = NULL;
    UINTN TableKey = 0;

    Status = gBS->LocateProtocol(&gEfiAcpiTableProtocolGuid, NULL, (VOID**)&AcpiTableProtocol);
    if (EFI_ERROR(Status) || !AcpiTableProtocol) {
        return Status;
    }

    UINTN TableSize = sizeof(SsdpTpmDevice);
    EFI_ACPI_DESCRIPTION_HEADER* Table = (EFI_ACPI_DESCRIPTION_HEADER*)AllocateZeroPool(TableSize);
    if (!Table) {
        return EFI_OUT_OF_RESOURCES;
    }

    CopyMem(Table, SsdpTpmDevice, TableSize);
    Table->Length = (UINT32)TableSize;

    TpmBypass_CalculateAcpiChecksum(Table);

    Status = AcpiTableProtocol->InstallAcpiTable(
        AcpiTableProtocol,
        Table,
        Table->Length,
        &TableKey
    );

    FreePool(Table);
    return Status;
}

EFI_STATUS TpmBypass_InstallAll(BOOLEAN* OutTpmSuccess, BOOLEAN* OutSsdtSuccess)
{
    EFI_STATUS Status = EFI_SUCCESS;
    BOOLEAN TpmOk = FALSE;
    BOOLEAN SsdtOk = FALSE;

#if CONFIG_ENABLE_TPM2_BYPASS
    EFI_STATUS tpmStatus = TpmBypass_InjectTpm2();
    TpmOk = !EFI_ERROR(tpmStatus);
    if (EFI_ERROR(tpmStatus) && !EFI_ERROR(Status)) {
        Status = tpmStatus;
    }
#else
    TpmOk = TRUE;
#endif

#if CONFIG_ENABLE_SSDT_BYPASS
    EFI_STATUS ssdtStatus = TpmBypass_InjectSsdt();
    SsdtOk = !EFI_ERROR(ssdtStatus);
    if (EFI_ERROR(ssdtStatus) && !EFI_ERROR(Status)) {
        Status = ssdtStatus;
    }
#else
    SsdtOk = TRUE;
#endif

    if (OutTpmSuccess) *OutTpmSuccess = TpmOk;
    if (OutSsdtSuccess) *OutSsdtSuccess = SsdtOk;

    return Status;
}
