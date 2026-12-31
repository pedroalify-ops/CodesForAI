#pragma once
#include <ntifs.h>
#include "process_utils.h"
#include "kernel_injector.h"

typedef struct _WATCHER_CONTEXT {
    KTIMER          Timer;
    KDPC            Dpc;
    WORK_QUEUE_ITEM WorkItem;
    WCHAR           TargetProcessName[64];
    PVOID           PayloadBuffer;
    SIZE_T          PayloadSize;
    PVOID           ThreadParameter;
    LARGE_INTEGER   Interval;
    BOOLEAN         InjectOnce;
    BOOLEAN         IsActive;
} WATCHER_CONTEXT, *PWATCHER_CONTEXT;

static VOID WatcherWorkItemRoutine(PVOID Parameter);

static VOID WatcherDpcRoutine(
    struct _KDPC* Dpc,
    PVOID         DeferredContext,
    PVOID         SystemArgument1,
    PVOID         SystemArgument2)
{
    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);

    PWATCHER_CONTEXT ctx = (PWATCHER_CONTEXT)DeferredContext;
    if (ctx && ctx->IsActive)
    {
        ExQueueWorkItem(&ctx->WorkItem, DelayedWorkQueue);
    }
}

static VOID WatcherWorkItemRoutine(PVOID Parameter)
{
    PWATCHER_CONTEXT ctx = (PWATCHER_CONTEXT)Parameter;
    if (!ctx || !ctx->IsActive) return;

    ULONG targetPid = 0;
    NTSTATUS status = FindProcessIdByName(ctx->TargetProcessName, &targetPid);

    if (NT_SUCCESS(status) && targetPid != 0)
    {
        HANDLE hThread = NULL;
        KernelInjectByPid(targetPid, ctx->PayloadBuffer, ctx->PayloadSize, ctx->ThreadParameter, &hThread);

        if (ctx->InjectOnce)
        {
            ctx->IsActive = FALSE;
            return;
        }
    }

    if (ctx->IsActive)
    {
        KeSetTimer(&ctx->Timer, ctx->Interval, &ctx->Dpc);
    }
}

static inline NTSTATUS StartProcessWatcher(
    PWATCHER_CONTEXT Context,
    const WCHAR*     TargetProcessName,
    PVOID            Payload,
    SIZE_T           PayloadSize,
    ULONG            IntervalSeconds,
    BOOLEAN          InjectOnce)
{
    if (!Context || !TargetProcessName || !Payload || !PayloadSize)
        return STATUS_INVALID_PARAMETER;

    RtlZeroMemory(Context, sizeof(WATCHER_CONTEXT));

    wcsncpy_s(Context->TargetProcessName, 64, TargetProcessName, _TRUNCATE);
    Context->PayloadBuffer   = Payload;
    Context->PayloadSize     = PayloadSize;
    Context->ThreadParameter = NULL;
    Context->InjectOnce      = InjectOnce;
    Context->IsActive        = TRUE;

    LONGLONG hundredNs = -((LONGLONG)(IntervalSeconds == 0 ? 1 : IntervalSeconds) * 10000000LL);
    Context->Interval.QuadPart = hundredNs;

    KeInitializeTimer(&Context->Timer);
    KeInitializeDpc(&Context->Dpc, WatcherDpcRoutine, Context);
    ExInitializeWorkItem(&Context->WorkItem, WatcherWorkItemRoutine, Context);

    ULONG initialPid = 0;
    if (NT_SUCCESS(FindProcessIdByName(TargetProcessName, &initialPid)) && initialPid != 0)
    {
        KernelInjectByPid(initialPid, Payload, PayloadSize, NULL, NULL);
        if (InjectOnce)
        {
            Context->IsActive = FALSE;
            return STATUS_SUCCESS;
        }
    }

    KeSetTimer(&Context->Timer, Context->Interval, &Context->Dpc);
    return STATUS_SUCCESS;
}

static inline VOID StopProcessWatcher(PWATCHER_CONTEXT Context)
{
    if (Context)
    {
        Context->IsActive = FALSE;
        KeCancelTimer(&Context->Timer);
    }
}
