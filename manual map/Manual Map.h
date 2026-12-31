#pragma once
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <string>

#pragma comment(lib, "ntdll.lib")

namespace ManualMap {

    struct MappingData {
        LPVOID BaseImage;
        PIMAGE_NT_HEADERS NtHeaders;
        PIMAGE_BASE_RELOCATION BaseReloc;
        PIMAGE_IMPORT_DESCRIPTOR ImportDirectory;
        LPVOID LoadLibraryA;
        LPVOID GetProcAddress;
    };

    typedef BOOL(WINAPI* DllEntryProc)(HINSTANCE, DWORD, LPVOID);
    typedef HMODULE(WINAPI* LoadLibraryAFunc)(LPCSTR);
    typedef FARPROC(WINAPI* GetProcAddressFunc)(HMODULE, LPCSTR);

    #define FLAG_RELOCATION(x) ((x >> 12) == IMAGE_REL_BASED_HIGHLOW || (x >> 12) == IMAGE_REL_BASED_DIR64)

    DWORD WINAPI LoaderShellcode(MappingData* pData) {
        if (!pData) return FALSE;

        BYTE* pBase = (BYTE*)pData->BaseImage;
        auto* pOpt = &pData->NtHeaders->OptionalHeader;

        auto _LoadLibraryA = (LoadLibraryAFunc)pData->LoadLibraryA;
        auto _GetProcAddress = (GetProcAddressFunc)pData->GetProcAddress;

        DWORD_PTR delta = (DWORD_PTR)pBase - pOpt->ImageBase;
        if (delta) {
            if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
                auto* pRelocData = (PIMAGE_BASE_RELOCATION)((DWORD_PTR)pBase +
                    pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);

                while (pRelocData->VirtualAddress) {
                    UINT AmountOfEntries = (pRelocData->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                    WORD* pRelativeInfo = (WORD*)(pRelocData + 1);

                    for (UINT i = 0; i < AmountOfEntries; i++) {
                        if (FLAG_RELOCATION(pRelativeInfo[i])) {
                            DWORD_PTR* pPatch = (DWORD_PTR*)((DWORD_PTR)pBase + pRelocData->VirtualAddress + (pRelativeInfo[i] & 0xFFF));
                            *pPatch += delta;
                        }
                    }

                    pRelocData = (PIMAGE_BASE_RELOCATION)((DWORD_PTR)pRelocData + pRelocData->SizeOfBlock);
                }
            }
        }

        if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size) {
            auto* pImportDescr = (PIMAGE_IMPORT_DESCRIPTOR)((DWORD_PTR)pBase +
                pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);

            while (pImportDescr->Name) {
                char* szMod = (char*)((DWORD_PTR)pBase + pImportDescr->Name);
                HMODULE hDll = _LoadLibraryA(szMod);

                ULONG_PTR* pThunkRef = (ULONG_PTR*)((DWORD_PTR)pBase + pImportDescr->OriginalFirstThunk);
                ULONG_PTR* pFuncRef = (ULONG_PTR*)((DWORD_PTR)pBase + pImportDescr->FirstThunk);

                if (!pThunkRef)
                    pThunkRef = pFuncRef;

                for (; *pThunkRef; pThunkRef++, pFuncRef++) {
                    if (IMAGE_SNAP_BY_ORDINAL(*pThunkRef)) {
                        *pFuncRef = (ULONG_PTR)_GetProcAddress(hDll, (LPCSTR)(*pThunkRef & 0xFFFF));
                    }
                    else {
                        auto* pImport = (PIMAGE_IMPORT_BY_NAME)((DWORD_PTR)pBase + (*pThunkRef));
                        *pFuncRef = (ULONG_PTR)_GetProcAddress(hDll, pImport->Name);
                    }
                }

                pImportDescr++;
            }
        }

        if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size) {
            auto* pTLS = (PIMAGE_TLS_DIRECTORY)((DWORD_PTR)pBase +
                pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
            auto* pCallback = (PIMAGE_TLS_CALLBACK*)(pTLS->AddressOfCallBacks);

            for (; pCallback && *pCallback; pCallback++) {
                (*pCallback)(pBase, DLL_PROCESS_ATTACH, nullptr);
            }
        }

        auto DllMain = (DllEntryProc)((DWORD_PTR)pBase + pOpt->AddressOfEntryPoint);
        DllMain((HINSTANCE)pBase, DLL_PROCESS_ATTACH, nullptr);

        return TRUE;
    }

    inline bool InjetaDLL(HANDLE hProcess, const wchar_t* caminhos) {
        HANDLE hFile = CreateFileW(caminhos, GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, 0, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return false;

        DWORD tamanhoArquivo = GetFileSize(hFile, nullptr);
        BYTE* pDadosOriginais = new BYTE[tamanhoArquivo];
        DWORD bytesLidos;
        ReadFile(hFile, pDadosOriginais, tamanhoArquivo, &bytesLidos, nullptr);
        CloseHandle(hFile);

        auto* pOldNtHeader = (PIMAGE_NT_HEADERS)((DWORD_PTR)pDadosOriginais +
            ((PIMAGE_DOS_HEADER)pDadosOriginais)->e_lfanew);
        auto* pOldOptHeader = &pOldNtHeader->OptionalHeader;

        LPVOID pTargetBase = VirtualAllocEx(hProcess, nullptr, pOldOptHeader->SizeOfImage,
            MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!pTargetBase) {
            delete[] pDadosOriginais;
            return false;
        }

        WriteProcessMemory(hProcess, pTargetBase, pDadosOriginais, pOldOptHeader->SizeOfHeaders, nullptr);

        auto* pSectionHeader = IMAGE_FIRST_SECTION(pOldNtHeader);
        for (UINT i = 0; i < pOldNtHeader->FileHeader.NumberOfSections; i++, pSectionHeader++) {
            if (pSectionHeader->SizeOfRawData) {
                WriteProcessMemory(hProcess,
                    (LPVOID)((DWORD_PTR)pTargetBase + pSectionHeader->VirtualAddress),
                    pDadosOriginais + pSectionHeader->PointerToRawData,
                    pSectionHeader->SizeOfRawData, nullptr);
            }
        }

        DADOS_MAPEAMENTO dados;
        dados.BaseImage = pTargetBase;
        dados.NtHeaders = (PIMAGE_NT_HEADERS)((DWORD_PTR)pTargetBase +
            ((PIMAGE_DOS_HEADER)pTargetBase)->e_lfanew);
        dados.LoadLibraryA = LoadLibraryA;
        dados.GetProcAddress = GetProcAddress;

        LPVOID pDataRemota = VirtualAllocEx(hProcess, nullptr, sizeof(DADOS_MAPEAMENTO),
            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        WriteProcessMemory(hProcess, pDataRemota, &dados, sizeof(DADOS_MAPEAMENTO), nullptr);

        LPVOID pShellcode = VirtualAllocEx(hProcess, nullptr, 4096,
            MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        WriteProcessMemory(hProcess, pShellcode, ShellcodeCarregador, 4096, nullptr);

        HANDLE hThread = CreateRemoteThread(hProcess, nullptr, 0,
            (LPTHREAD_START_ROUTINE)pShellcode, pDataRemota, 0, nullptr);

        if (hThread) {
            WaitForSingleObject(hThread, INFINITE);
            CloseHandle(hThread);
        }

        VirtualFreeEx(hProcess, pDataRemota, 0, MEM_RELEASE);
        VirtualFreeEx(hProcess, pShellcode, 0, MEM_RELEASE);
        delete[] pDadosOriginais;

        return hThread != nullptr;
    }

    inline DWORD AchaProcessoPorNome(const wchar_t* nomeProcesso) {
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnap == INVALID_HANDLE_VALUE) return 0;

        PROCESSENTRY32W pe = {sizeof(pe)};
        DWORD pid = 0;

        if (Process32FirstW(hSnap, &pe)) {
            do {
                if (_wcsicmp(pe.szExeFile, nomeProcesso) == 0) {
                    pid = pe.th32ProcessID;
                    break;
                }
            } while (Process32NextW(hSnap, &pe));
        }

        CloseHandle(hSnap);
        return pid;
    }

    inline bool InjetaNoSpotify() {
        DWORD pid = AchaProcessoPorNome(L"Spotify.exe");
        if (!pid) return false;

        HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
        if (!hProcess) return false;

        wchar_t caminhos[MAX_PATH];
        GetModuleFileNameW(GetModuleHandleA("samcli.dll"), caminhos, MAX_PATH);

        bool resultado = InjetaDLL(hProcess, caminhos);
        CloseHandle(hProcess);

        return resultado;
    }
}
