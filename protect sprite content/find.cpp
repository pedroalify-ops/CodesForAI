auto gre_protect_sprite_content_address = reinterpret_cast<PVOID>(FindPatternImage(kernelBase, "\xE8\x00\x00\x00\x00\x8B\xF8\x85\xC0\x75\x0E", "x????xxxxxx"));
 
	if (gre_protect_sprite_content_address == 0)
		return STATUS_INVALID_ADDRESS;
 
	gre_protect_sprite_content_address = reinterpret_cast<PVOID>(to_rva(reinterpret_cast<uintptr_t>(gre_protect_sprite_content_address), 1));