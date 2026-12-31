#include <ntifs.h>
#include <ntddk.h>
#include <fltKernel.h>

PFLT_FILTER g_FilterHandle = NULL;
UNICODE_STRING g_PrefetchPath;

CONST FLT_OPERATION_REGISTRATION Callbacks[] = {
    {
        IRP_MJ_WRITE,
        0,
        NULL,
        PrefetchWriteCheck
    },
    { IRP_MJ_OPERATION_END }
};

CONST FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    Callbacks,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

FLT_PREOP_CALLBACK_STATUS PrefetchWriteCheck(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext
)
{
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(FltObjects);

    PFLT_FILE_NAME_INFORMATION FileNameInfo = NULL;
    NTSTATUS Status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &FileNameInfo
    );

    if (!NT_SUCCESS(Status) || !FileNameInfo)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    if (FileNameInfo->Name.Length < 100)
    {
        FltReleaseFileNameInformation(FileNameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    UNICODE_STRING PrefetchSig;
    RtlInitUnicodeString(&PrefetchSig, L"\\Windows\\Prefetch\\");

    if (RtlPrefixUnicodeString(&PrefetchSig, &FileNameInfo->Name, TRUE))
    {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;

        FltReleaseFileNameInformation(FileNameInfo);
        return FLT_PREOP_COMPLETE;
    }

    FltReleaseFileNameInformation(FileNameInfo);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

NTSTATUS InitPrefetchBlocker(VOID)
{
    RtlInitUnicodeString(&g_PrefetchPath, L"\\Windows\\Prefetch");

    NTSTATUS Status = FltRegisterFilter(
        g_DriverObject,
        &FilterRegistration,
        &g_FilterHandle
    );

    if (!NT_SUCCESS(Status))
        return Status;

    Status = FltStartFiltering(g_FilterHandle);
    return Status;
}

VOID CleanupPrefetchBlocker(VOID)
{
    if (g_FilterHandle)
    {
        FltUnregisterFilter(g_FilterHandle);
        g_FilterHandle = NULL;
    }
}