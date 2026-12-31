PVOID getModuleBase(const char* moduleName)
{
    PVOID addr = 0;
 
    ULONG size = 0;
    NTSTATUS status = ZwQuerySystemInformation(SystemModuleInformation, 0, 0, &size);
    if (STATUS_INFO_LENGTH_MISMATCH != status) {
        log("ZwQuerySystemInformation for size failed: %x\n", status);
        return addr;
    }
 
    PSYSTEM_MODULE_INFORMATION modules = ExAllocatePool(NonPagedPool, size);
    if (!modules) {
        log("Failed to allocate %d bytes for modules\n", size);
        return addr;
    }
 
    if (!NT_SUCCESS(status = ZwQuerySystemInformation(SystemModuleInformation, modules, size, 0))) {
        log("ZwQuerySystemInformation failed: %x\n", status);
 
        ExFreePool(modules);
        return addr;
    }
 
    for (ULONG i = 0; i < modules->ulModuleCount; ++i) {
        SYSTEM_MODULE_ENTRY m = modules->Modules[i];
        if (strstr((PCHAR)m.ImageName, moduleName)) {
            addr = m.Base;
            break;
        }
    }
 
    ExFreePool(modules);
    return addr;
}