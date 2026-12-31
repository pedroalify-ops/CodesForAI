#pragma once
#ifndef MAP_DRIVER_H
#define MAP_DRIVER_H

#include <Uefi.h>
#include "some_nt_defs.h"
#include "util.h"

#ifdef __cplusplus
extern "C" {
#endif

extern VOID* g_kernel_base;









 
NTSTATUS ManualMapDriver(const BYTE* ImageBase, UINTN ImageSize);







 
NTSTATUS ManualMapArray(BYTE* bytes);

#ifdef __cplusplus
}
#endif

#endif 