#include <ntifs.h>
#include <ntddk.h>

NTSTATUS ProtectProcess(UINT64 TargetPid)
{
    PEPROCESS TargetProcess = NULL;
    NTSTATUS Status = PsLookupProcessByProcessId((HANDLE)TargetPid, &TargetProcess);
    if (!NT_SUCCESS(Status))
        return Status;

    ULONG_PTR ProcessAddress = (ULONG_PTR)TargetProcess;
    
    
    
    BYTE PspLightProtection = 0x52;  
    BYTE PspFullProtection = 0x62;   
    ULONG ProtectionOffset = 0x87A;

    BYTE* ProtectionByte = (BYTE*)(ProcessAddress + ProtectionOffset);
    *ProtectionByte = PspLightProtection;

    
    ULONG_PTR EProcessFlags2 = 0x87A - 0x2;
    BYTE* Flags2Byte = (BYTE*)(ProcessAddress + EProcessFlags2);
    *Flags2Byte |= 0x10;

    ObDereferenceObject(TargetProcess);
    return STATUS_SUCCESS;
}

NTSTATUS UnprotectProcess(UINT64 TargetPid)
{
    PEPROCESS TargetProcess = NULL;
    NTSTATUS Status = PsLookupProcessByProcessId((HANDLE)TargetPid, &TargetProcess);
    if (!NT_SUCCESS(Status))
        return Status;

    ULONG_PTR ProcessAddress = (ULONG_PTR)TargetProcess;
    ULONG ProtectionOffset = 0x87A;

    BYTE* ProtectionByte = (BYTE*)(ProcessAddress + ProtectionOffset);
    *ProtectionByte = 0x00;

    ObDereferenceObject(TargetProcess);
    return STATUS_SUCCESS;
}

NTSTATUS BlockProcessHandles(UINT64 TargetPid)
{
    PEPROCESS TargetProcess = NULL;
    NTSTATUS Status = PsLookupProcessByProcessId((HANDLE)TargetPid, &TargetProcess);
    if (!NT_SUCCESS(Status))
        return Status;

    HANDLE TargetHandle = NULL;
    Status = ObOpenObjectByPointer(
        TargetProcess,
        0,
        NULL,
        GENERIC_ALL,
        *PsProcessType,
        KernelMode,
        &TargetHandle
    );

    if (NT_SUCCESS(Status) && TargetHandle)
    {
        HANDLE_TABLE_ENTRY* HandleEntry = NULL;
        
        ULONG_PTR HandleTableAddress = *(ULONG_PTR*)((ULONG_PTR)PsGetCurrentProcess() + 0x570);
        if (HandleTableAddress)
        {
            HandleTableAddress = HandleTableAddress & ~0xF;
            ULONG_PTR TableCode = *(ULONG_PTR*)HandleTableAddress;
            
            if (!(TableCode & 0x1))
            {
                HandleEntry = (HANDLE_TABLE_ENTRY*)(TableCode + ((ULONG_PTR)TargetHandle >> 2) * sizeof(HANDLE_TABLE_ENTRY));
                
                if (HandleEntry)
                {
                    HandleEntry->LowValue = (ULONG_PTR)TargetProcess | 0x1;
                    HandleEntry->HighValue = 0xFFFFFFFF;
                    HandleEntry->Attributes = 0xFFFFFFFF;
                }
            }
        }

        ZwClose(TargetHandle);
    }

    ObDereferenceObject(TargetProcess);
    return STATUS_SUCCESS;
}