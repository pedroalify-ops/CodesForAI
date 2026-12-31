int64_t(*GreProtectSpriteContent) (int64_t, uint64_t, int32_t, char);
 
NTSTATUS init_function()
{
 
	PVOID kernelBase = getModuleBase("win32kfull.sys");
 
	*(PVOID*)&GreProtectSpriteContent = FindPatternImage(kernelBase, "\xE8\x00\x00\x00\x00\x8B\xF8\x85\xC0\x75\x0E", "x????xxxxxx")
 
}