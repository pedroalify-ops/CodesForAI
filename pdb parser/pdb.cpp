#include <Windows.h>
#include <DbgHelp.h>
#include <iostream>
#include <string>
#include <vector>

#pragma comment(lib, "Dbghelp.lib")

std::uint32_t resolve_offset_from_pdb(const std::string& module_path, const std::string& struct_name, const std::string& member_name) {
    HANDLE hProcess = GetCurrentProcess();
    std::uint32_t found_offset = 0;

    SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOAD | SYMOPT_DEBUG);
    
    const char* sym_path = "srv*C:\\Symbols*https://msdl.microsoft.com/download/symbols";
    if (!SymInitialize(hProcess, sym_path, FALSE)) {
        return 0;
    }

    DWORD64 base_address = SymLoadModuleEx(hProcess, NULL, module_path.c_str(), NULL, 0, 0, NULL, 0);
    if (base_address == 0) {
        SymCleanup(hProcess);
        return 0;
    }

    SYMBOL_INFO_PACKAGE sym_info = { 0 };
    sym_info.si.SizeOfStruct = sizeof(SYMBOL_INFO);
    sym_info.si.MaxNameLen = MAX_SYM_NAME;

    if (SymGetTypeFromName(hProcess, base_address, struct_name.c_str(), &sym_info.si)) {
        
        DWORD child_count = 0;
        SymGetTypeInfo(hProcess, base_address, sym_info.si.TypeIndex, TI_GET_CHILDRENCOUNT, &child_count);

        if (child_count > 0) {
            std::vector<BYTE> children_buffer(sizeof(TI_FINDCHILDREN_PARAMS) + (child_count * sizeof(ULONG)));
            auto* children = reinterpret_cast<TI_FINDCHILDREN_PARAMS*>(children_buffer.data());
            children->Count = child_count;
            children->Start = 0;

            if (SymGetTypeInfo(hProcess, base_address, sym_info.si.TypeIndex, TI_FINDCHILDREN, children)) {
                
                for (ULONG i = 0; i < child_count; ++i) {
                    WCHAR* pMemberName = nullptr;
                    
                    if (SymGetTypeInfo(hProcess, base_address, children->ChildId[i], TI_GET_SYMNAME, &pMemberName)) {
                        
                        std::wstring wName(pMemberName);
                        std::string current_member_name(wName.begin(), wName.end());
                        LocalFree(pMemberName);
                        
                        if (current_member_name == member_name) {
                            DWORD offset = 0;
                            SymGetTypeInfo(hProcess, base_address, children->ChildId[i], TI_GET_OFFSET, &offset);
                            found_offset = offset;
                            break;
                        }
                    }
                }
            }
        }
    }

    SymUnloadModule64(hProcess, base_address);
    SymCleanup(hProcess);

    return found_offset;
}

int main() {
    char system_dir[MAX_PATH];
    GetSystemDirectoryA(system_dir, MAX_PATH);
    std::string ntoskrnl_path = std::string(system_dir) + "\\ntoskrnl.exe";

    std::uint32_t dtb_offset = resolve_offset_from_pdb(ntoskrnl_path, "_EPROCESS", "DirectoryTableBase");
    std::uint32_t token_offset = resolve_offset_from_pdb(ntoskrnl_path, "_EPROCESS", "Token");

    std::cout << "_EPROCESS->DirectoryTableBase offset: 0x" << std::hex << dtb_offset << "\n";
    std::cout << "_EPROCESS->Token offset: 0x" << std::hex << token_offset << "\n";

    return 0;
}