VOID PatchTcg2EventLog() {
    UINT8* LogStart = NULL;
    UINTN LogLen = 0;
    BOOLEAN Patched = FALSE;

    LINKED_TCG2_FINAL_EVENTS_TABLE* ConfigTable = NULL;
    for (UINTN i = 0; i < gST->NumberOfTableEntries; i++) {
        if (CompareGuid(&gST->ConfigurationTable[i].VendorGuid, &gEfiTcg2FinalEventsTableGuid)) {
            ConfigTable = (LINKED_TCG2_FINAL_EVENTS_TABLE*)gST->ConfigurationTable[i].VendorTable;
            break;
        }
    }

    if (ConfigTable) {
        LogStart = (UINT8*)(ConfigTable + 1);
        LogLen = ConfigTable->Length;
    }
    else {
        EFI_TCG2_PROTOCOL* Tcg2 = NULL;
        EFI_STATUS Status = gBS->LocateProtocol(&gEfiTcg2ProtocolGuid, NULL, (VOID**)&Tcg2);
        if (!EFI_ERROR(Status) && Tcg2 != NULL) {
            EFI_PHYSICAL_ADDRESS LogLoc = 0; EFI_PHYSICAL_ADDRESS LogLam = 0; BOOLEAN Truncated = FALSE;
            Status = Tcg2->GetEventLog(Tcg2, 2, &LogLoc, &LogLam, &Truncated);
            if (!EFI_ERROR(Status) && LogLoc != 0) {
                LogStart = (UINT8*)LogLoc;
                LogLen = (UINTN)(LogLam - LogLoc);
                LogSuccess(L"Tabela TCG encontrada via Protocolo.");
            }
        }
    }

    if (!LogStart || LogLen == 0) return;

    CHAR16* SbStr = L"SecureBoot";
    UINTN SbLen = 20;
    if (LogLen > 0x1000000) LogLen = 0x100000;

    for (UINT8* p = LogStart; p < LogStart + LogLen - SbLen - 64; p++) {
        BOOLEAN FoundStr = TRUE;
        for (UINTN k = 0; k < SbLen; k++) {
            if (p[k] != ((UINT8*)SbStr)[k]) { FoundStr = FALSE; break; }
        }
        if (FoundStr) {
            for (UINTN j = SbLen; j < SbLen + 64; j++) {
                if (p[j] == 0x00) { p[j] = 0x01; Patched = TRUE; }
            }
        }
    }
    if (Patched) LogSuccess(L"TCG2 Log: SecureBoot -> ON (Patched).");
}