VOID FindWindowsBootOption() {
    EFI_STATUS Status;
    UINT16* BootOrder = NULL;
    UINTN BootOrderSize = 0;
    extern UINT16 gWindowsBootId;

    Status = gRT->GetVariable(L"BootOrder", &gEfiGlobalVariableGuid, NULL, &BootOrderSize, NULL);
    if (Status == EFI_BUFFER_TOO_SMALL) {
        BootOrder = AllocatePool(BootOrderSize);
        Status = gRT->GetVariable(L"BootOrder", &gEfiGlobalVariableGuid, NULL, &BootOrderSize, BootOrder);
    }

    if (EFI_ERROR(Status) || !BootOrder) {
        if (BootOrder) FreePool(BootOrder);
        return;
    }

    UINTN Count = BootOrderSize / sizeof(UINT16);
    BOOLEAN Found = FALSE;

    for (UINTN i = 0; i < Count; i++) {
        CHAR16 BootVarName[16];
        UnicodeSPrint(BootVarName, sizeof(BootVarName), L"Boot%04x", BootOrder[i]);
        UINTN OptionSize = 0;
        Status = gRT->GetVariable(BootVarName, &gEfiGlobalVariableGuid, NULL, &OptionSize, NULL);

        if (Status == EFI_BUFFER_TOO_SMALL) {
            UINT8* OptionData = AllocatePool(OptionSize);
            gRT->GetVariable(BootVarName, &gEfiGlobalVariableGuid, NULL, &OptionSize, OptionData);

            if (OptionSize > 10) {
                for (UINTN k = 0; k < OptionSize - 14; k++) {
                    if (OptionData[k] == 'W' && OptionData[k + 2] == 'i' && OptionData[k + 4] == 'n') {
                        gWindowsBootId = BootOrder[i];
                        Found = TRUE;
                        break;
                    }
                }
            }
            FreePool(OptionData);
        }
        if (Found) break;
    }
    FreePool(BootOrder);
}