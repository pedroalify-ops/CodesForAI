#pragma once
#ifndef KERNEL_MAPPER_H
#define KERNEL_MAPPER_H

#include <Uefi.h>
#include "config.h"
#include "some_nt_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

extern VOID* g_kernel_base;

VOID KernelMapper_SetCustomPayload(const BYTE* Data, UINTN Size);

VOID* KernelMapper_GetKernelBase(VOID);

EFI_STATUS KernelMapper_Install(VOID);

#ifdef __cplusplus
}
#endif

#endif
