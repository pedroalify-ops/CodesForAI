#include <ntddk.h>

static PDRIVER_DISPATCH g_OriginalDispatch = nullptr;


NTSTATUS HookedDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);

    if (stack->MajorFunction == IRP_MJ_DEVICE_CONTROL) {
        ULONG controlCode = stack->Parameters.DeviceIoControl.IoControlCode;
        
 
        DbgPrint("IOCTL Interceptada: 0x%X\n", controlCode);
    }


    return g_OriginalDispatch(DeviceObject, Irp);
}


NTSTATUS InstallHook(PCWSTR targetDeviceName) {
    UNICODE_STRING devName;
    RtlInitUnicodeString(&devName, targetDeviceName);

    PFILE_OBJECT fileObj = nullptr;
    PDEVICE_OBJECT devObj = nullptr;

    NTSTATUS status = IoGetDeviceObjectPointer(&devName, FILE_READ_DATA, &fileObj, &devObj);
    if (!NT_SUCCESS(status)) return status;

    PDRIVER_OBJECT targetDriver = devObj->DriverObject;

    g_OriginalDispatch = (PDRIVER_DISPATCH)InterlockedExchangePointer(
        (PVOID*)&targetDriver->MajorFunction[IRP_MJ_DEVICE_CONTROL],
        (PVOID)HookedDispatch
    );


    ObDereferenceObject(fileObj);

    return STATUS_SUCCESS;
}