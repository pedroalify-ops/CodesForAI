#pragma once
#include <ntifs.h>
#include <windef.h>
#include "../core/handlers/structs.h"
#include "../core/handlers/callstack.h"
#include "../core/handlers/imports.h"

namespace Shadow
{
	NTSTATUS ShadowRead(ReadStruct x);
	NTSTATUS ShadowWrite(WriteStruct x);
}