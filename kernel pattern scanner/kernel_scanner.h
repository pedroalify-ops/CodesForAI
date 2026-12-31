#pragma once
#include <ntifs.h>

#ifndef BOOL
typedef int BOOL;
#endif
#ifndef TRUE
#define TRUE 1
#endif
#ifndef FALSE
#define FALSE 0
#endif

#define KERNEL_SCANNER_MAX_SIG_LEN 256

static inline int ScannerHexToInt(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static inline BOOLEAN ScannerCheckMask(const UCHAR* base, const UCHAR* pattern, const char* mask)
{
    for (; *mask; ++base, ++pattern, ++mask)
    {
        if (*mask == 'x' && *base != *pattern)
            return FALSE;
    }
    return TRUE;
}

static inline PVOID FindPatternRaw(PVOID BaseAddress, SIZE_T RegionSize, const UCHAR* Pattern, const char* Mask)
{
    if (!BaseAddress || !Pattern || !Mask) return NULL;

    SIZE_T maskLen = strlen(Mask);
    if (RegionSize < maskLen) return NULL;

    SIZE_T searchLimit = RegionSize - maskLen;
    for (SIZE_T i = 0; i <= searchLimit; ++i)
    {
        PVOID currentAddr = (PVOID)((ULONG_PTR)BaseAddress + i);
        if (!MmIsAddressValid(currentAddr)) continue;

        __try {
            if (ScannerCheckMask((const UCHAR*)currentAddr, Pattern, Mask))
                return currentAddr;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            continue;
        }
    }
    return NULL;
}

static inline PVOID ResolveRipRelativeAddress(PVOID InstructionAddress, ULONG OffsetPosition, ULONG InstructionLength)
{
    if (!InstructionAddress) return NULL;

    ULONG_PTR instr = (ULONG_PTR)InstructionAddress;
    if (!MmIsAddressValid((PVOID)(instr + OffsetPosition))) return NULL;

    LONG relOffset = 0;
    __try {
        relOffset = *(PLONG)(instr + OffsetPosition);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return NULL;
    }

    return (PVOID)(instr + InstructionLength + relOffset);
}

static inline PVOID FindPattern(
    PVOID       BaseAddress,
    SIZE_T      RegionSize,
    const char* Signature,
    LONG        ResultOffset,
    BOOLEAN     Dereference,
    ULONG       DerefOffset)
{
    if (!BaseAddress || !Signature) return NULL;

    UCHAR pattern[KERNEL_SCANNER_MAX_SIG_LEN] = {0};
    char  mask[KERNEL_SCANNER_MAX_SIG_LEN]    = {0};
    int   len = 0;
    const char* s = Signature;

    while (*s && len < KERNEL_SCANNER_MAX_SIG_LEN)
    {
        if (*s == ' ') { s++; continue; }
        if (*s == '?')
        {
            mask[len]    = '?';
            pattern[len] = 0;
            s++;
            if (*s == '?') s++;
        }
        else
        {
            int h1 = ScannerHexToInt(s[0]);
            int h2 = ScannerHexToInt(s[1]);
            if (h1 == -1 || h2 == -1) break;

            mask[len]    = 'x';
            pattern[len] = (UCHAR)((h1 << 4) | h2);
            s += 2;
        }
        len++;
    }
    mask[len] = '\0';

    PVOID match = FindPatternRaw(BaseAddress, RegionSize, pattern, mask);
    if (match)
    {
        match = (PVOID)((ULONG_PTR)match + ResultOffset);
        if (Dereference)
        {
            match = ResolveRipRelativeAddress(match, DerefOffset, DerefOffset + sizeof(LONG));
        }
    }
    return match;
}

static inline NTSTATUS SafeWriteMemory(PVOID TargetAddress, const VOID* SourceBuffer, SIZE_T ByteCount)
{
    if (!TargetAddress || !SourceBuffer || !ByteCount)
        return STATUS_INVALID_PARAMETER;

    PMDL mdl = IoAllocateMdl(TargetAddress, (ULONG)ByteCount, FALSE, FALSE, NULL);
    if (!mdl)
        return STATUS_INSUFFICIENT_RESOURCES;

    __try {
        MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        IoFreeMdl(mdl);
        return STATUS_ACCESS_VIOLATION;
    }

    PVOID mapped = MmMapLockedPagesSpecifyCache(mdl, KernelMode, MmCached, NULL, FALSE, NormalPagePriority);
    if (!mapped)
    {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NTSTATUS status = STATUS_SUCCESS;
    __try {
        RtlCopyMemory(mapped, SourceBuffer, ByteCount);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = STATUS_ACCESS_VIOLATION;
    }

    MmUnmapLockedPages(mapped, mdl);
    MmUnlockPages(mdl);
    IoFreeMdl(mdl);
    return status;
}

static inline NTSTATUS SafeReadMemory(const VOID* SourceAddress, PVOID TargetBuffer, SIZE_T ByteCount)
{
    if (!SourceAddress || !TargetBuffer || !ByteCount)
        return STATUS_INVALID_PARAMETER;

    NTSTATUS status = STATUS_SUCCESS;
    __try {
        RtlCopyMemory(TargetBuffer, SourceAddress, ByteCount);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = STATUS_ACCESS_VIOLATION;
    }
    return status;
}
