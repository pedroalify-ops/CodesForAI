#pragma once
#include <ntifs.h>

#ifndef POOL_FLAG_NON_PAGED
#define POOL_FLAG_NON_PAGED 0x00000040ULL
#endif
#ifndef POOL_FLAG_PAGED
#define POOL_FLAG_PAGED     0x00000002ULL
#endif

#if defined(__cplusplus)
extern "C" {
#endif
NTKERNELAPI ULONG NTAPI RtlRandomEx(_Inout_ PULONG Seed);
#if defined(__cplusplus)
}
#endif

static ULONG g_StealthAllocSeed = 0;

static inline VOID StealthAllocSetSeed(ULONG NewSeed)
{
    g_StealthAllocSeed = NewSeed;
}

static inline ULONG StealthAllocRandomRange(ULONG Min, ULONG Max)
{
    if (g_StealthAllocSeed == 0)
    {
        g_StealthAllocSeed = (ULONG)__rdtsc();
    }

    if (Max <= Min) return Min;

    const ULONG scale = (ULONG)(MAXINT32) / (Max - Min);
    return RtlRandomEx(&g_StealthAllocSeed) / scale + Min;
}

static inline ULONG StealthGetRandomPoolTag(const ULONG* CustomTagsArray, ULONG CustomTagsCount)
{
    static const ULONG DefaultSystemTags[] = {
        ' prI', '+prI', 'eliF', 'atuM', 'sFtN',
        'ameS', 'RwtE', 'nevE', ' daV', 'sdaV',
        'aCmM', '  oI', 'tiaW', 'eSmM', 'CPLA',
        'GwtE', ' ldM', 'erhT', 'cScC', 'KgxD',
    };

    if (CustomTagsArray && CustomTagsCount > 0)
    {
        ULONG idx = StealthAllocRandomRange(0, CustomTagsCount);
        return CustomTagsArray[idx];
    }

    const ULONG count = sizeof(DefaultSystemTags) / sizeof(DefaultSystemTags[0]);
    ULONG idx = StealthAllocRandomRange(0, count);
    return DefaultSystemTags[idx];
}

static inline ULONG StealthGetWindowsBuild(VOID)
{
    static ULONG buildNumber = 0;
    if (buildNumber == 0)
    {
        RTL_OSVERSIONINFOW osv = {0};
        osv.dwOSVersionInfoSize = sizeof(osv);
        if (NT_SUCCESS(RtlGetVersion(&osv)))
        {
            buildNumber = osv.dwBuildNumber;
        }
        else
        {
            buildNumber = 19041;
        }
    }
    return buildNumber;
}

static inline PVOID StealthAllocatePoolEx(SIZE_T Size, BOOLEAN Paged, BOOLEAN ZeroMemory, ULONG CustomTag)
{
    ULONG tag = (CustomTag != 0) ? CustomTag : StealthGetRandomPoolTag(NULL, 0);
    PVOID buffer = NULL;

    if (StealthGetWindowsBuild() >= 19041)
    {
        POOL_FLAGS flags = Paged ? POOL_FLAG_PAGED : POOL_FLAG_NON_PAGED;
        buffer = ExAllocatePool2(flags, Size, tag);
    }
    else
    {
#pragma warning(push)
#pragma warning(disable: 4996)
        POOL_TYPE poolType = Paged ? PagedPool : NonPagedPool;
        buffer = ExAllocatePoolWithTag(poolType, Size, tag);
#pragma warning(pop)
    }

    if (buffer && ZeroMemory)
    {
        RtlZeroMemory(buffer, Size);
    }

    return buffer;
}

static inline PVOID StealthAllocateNonPaged(SIZE_T Size)
{
    return StealthAllocatePoolEx(Size, FALSE, TRUE, 0);
}

static inline VOID StealthFreePool(PVOID Buffer)
{
    if (Buffer)
    {
        ExFreePool(Buffer);
    }
}
