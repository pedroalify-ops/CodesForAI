#pragma once
#include <ntifs.h>
#include <ntimage.h>

#ifndef PE_ERROR_VALUE
#define PE_ERROR_VALUE ((ULONG)-1)
#endif

#ifndef SystemModuleInformation
#define SystemModuleInformation 11
#endif

#ifndef SSDT_TAG
#define SSDT_TAG 'TdsS'
#endif

typedef struct _SSDTStruct {
    LONG*  pServiceTable;
    PVOID  pCounterTable;
#ifdef _WIN64
    ULONGLONG NumberOfServices;
#else
    ULONG     NumberOfServices;
#endif
    PCHAR  pArgumentTable;
} SSDTStruct;

typedef struct _SYSTEM_MODULE_ENTRY {
    HANDLE Section;
    PVOID  MappedBase;
    PVOID  ImageBase;
    ULONG  ImageSize;
    ULONG  Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR  FullPathName[256];
} SYSTEM_MODULE_ENTRY, *PSYSTEM_MODULE_ENTRY;

#pragma warning(disable:4200)
typedef struct _SYSTEM_MODULE_INFORMATION {
    ULONG Count;
    SYSTEM_MODULE_ENTRY Module[1];
} SYSTEM_MODULE_INFORMATION, *PSYSTEM_MODULE_INFORMATION;

#if defined(__cplusplus)
extern "C" {
#endif
NTKERNELAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    IN ULONG SystemInformationClass,
    OUT PVOID SystemInformation,
    IN ULONG SystemInformationLength,
    OUT PULONG ReturnLength OPTIONAL);

NTKERNELAPI PIMAGE_NT_HEADERS NTAPI RtlImageNtHeader(_In_ PVOID Base);
#if defined(__cplusplus)
}
#endif

static unsigned char* g_CachedNtdllBuffer = NULL;
static ULONG          g_CachedNtdllSize   = 0;

static inline PVOID GetKernelModuleBase(const char* ModuleName, PULONG OutImageSize)
{
    ULONG sysInfoSize = 0;
    ZwQuerySystemInformation(SystemModuleInformation, &sysInfoSize, 0, &sysInfoSize);
    if (!sysInfoSize) return NULL;

    PSYSTEM_MODULE_INFORMATION pSysInfo = (PSYSTEM_MODULE_INFORMATION)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sysInfoSize * 2, SSDT_TAG);
    if (!pSysInfo) return NULL;

    RtlZeroMemory(pSysInfo, sysInfoSize * 2);
    NTSTATUS status = ZwQuerySystemInformation(SystemModuleInformation, pSysInfo, sysInfoSize * 2, &sysInfoSize);

    PVOID foundBase = NULL;
    ULONG foundSize = 0;

    if (NT_SUCCESS(status) && pSysInfo->Count > 0)
    {
        if (ModuleName == NULL)
        {
            foundBase = pSysInfo->Module[0].ImageBase;
            foundSize = pSysInfo->Module[0].ImageSize;
        }
        else
        {
            for (ULONG i = 0; i < pSysInfo->Count; i++)
            {
                const char* entryName = (const char*)(pSysInfo->Module[i].FullPathName + pSysInfo->Module[i].OffsetToFileName);
                if (_stricmp(entryName, ModuleName) == 0)
                {
                    foundBase = pSysInfo->Module[i].ImageBase;
                    foundSize = pSysInfo->Module[i].ImageSize;
                    break;
                }
            }
        }
    }

    if (OutImageSize) *OutImageSize = foundSize;
    ExFreePool(pSysInfo);
    return foundBase;
}

static inline PVOID GetKernelBase(PULONG OutImageSize)
{
    return GetKernelModuleBase(NULL, OutImageSize);
}

static inline NTSTATUS LoadSystemDll(const WCHAR* DllPath, unsigned char** OutBuffer, ULONG* OutSize)
{
    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_UNSUCCESSFUL;

    const WCHAR* targetPath = (DllPath != NULL) ? DllPath : L"\\SystemRoot\\system32\\ntdll.dll";

    UNICODE_STRING            fileName;
    OBJECT_ATTRIBUTES         objectAttributes;
    HANDLE                    fileHandle;
    IO_STATUS_BLOCK           ioStatusBlock;
    FILE_STANDARD_INFORMATION stdInfo = {0};
    LARGE_INTEGER             byteOffset = {0};

    RtlInitUnicodeString(&fileName, targetPath);
    InitializeObjectAttributes(&objectAttributes, &fileName,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    NTSTATUS ntStatus = ZwCreateFile(&fileHandle, GENERIC_READ, &objectAttributes,
        &ioStatusBlock, NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
        FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);

    if (!NT_SUCCESS(ntStatus)) return ntStatus;

    ntStatus = ZwQueryInformationFile(fileHandle, &ioStatusBlock,
        &stdInfo, sizeof(stdInfo), FileStandardInformation);
    if (!NT_SUCCESS(ntStatus))
    {
        ZwClose(fileHandle);
        return ntStatus;
    }

    ULONG fileSize = stdInfo.EndOfFile.LowPart;
    unsigned char* fileData = (unsigned char*)ExAllocatePool2(POOL_FLAG_NON_PAGED, fileSize, SSDT_TAG);
    if (!fileData)
    {
        ZwClose(fileHandle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    ntStatus = ZwReadFile(fileHandle, NULL, NULL, NULL, &ioStatusBlock,
        fileData, fileSize, &byteOffset, NULL);

    if (!NT_SUCCESS(ntStatus))
    {
        ExFreePool(fileData);
        fileData = NULL;
        fileSize = 0;
    }

    ZwClose(fileHandle);

    if (OutBuffer) *OutBuffer = fileData;
    if (OutSize)   *OutSize = fileSize;

    return ntStatus;
}

static inline NTSTATUS EnsureNtdllCached(VOID)
{
    if (g_CachedNtdllBuffer != NULL) return STATUS_SUCCESS;
    return LoadSystemDll(NULL, &g_CachedNtdllBuffer, &g_CachedNtdllSize);
}

static inline VOID FreeNtdllCache(VOID)
{
    if (g_CachedNtdllBuffer)
    {
        ExFreePool(g_CachedNtdllBuffer);
        g_CachedNtdllBuffer = NULL;
        g_CachedNtdllSize = 0;
    }
}

static inline ULONG RvaToOffset(PIMAGE_NT_HEADERS pNth, ULONG Rva, ULONG FileSize)
{
    PIMAGE_SECTION_HEADER psh = IMAGE_FIRST_SECTION(pNth);
    USHORT n = pNth->FileHeader.NumberOfSections;
    for (USHORT i = 0; i < n; i++, psh++)
    {
        if (psh->VirtualAddress <= Rva &&
            (psh->VirtualAddress + psh->Misc.VirtualSize) > Rva)
        {
            Rva -= psh->VirtualAddress;
            Rva += psh->PointerToRawData;
            return (Rva < FileSize) ? Rva : PE_ERROR_VALUE;
        }
    }
    return PE_ERROR_VALUE;
}

static inline ULONG GetExportOffset(const unsigned char* pData, ULONG FileSize, const char* ExportName)
{
    if (!pData || !ExportName) return PE_ERROR_VALUE;

    PIMAGE_DOS_HEADER pdh = (PIMAGE_DOS_HEADER)pData;
    if (pdh->e_magic != IMAGE_DOS_SIGNATURE) return PE_ERROR_VALUE;

    PIMAGE_NT_HEADERS pnth = (PIMAGE_NT_HEADERS)(pData + pdh->e_lfanew);
    if (pnth->Signature != IMAGE_NT_SIGNATURE) return PE_ERROR_VALUE;

    PIMAGE_DATA_DIRECTORY pdd = NULL;
    if (pnth->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        pdd = ((PIMAGE_NT_HEADERS64)pnth)->OptionalHeader.DataDirectory;
    else
        pdd = ((PIMAGE_NT_HEADERS32)pnth)->OptionalHeader.DataDirectory;

    ULONG expRva = pdd[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    ULONG expSize = pdd[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    ULONG expOff = RvaToOffset(pnth, expRva, FileSize);
    if (expOff == PE_ERROR_VALUE) return PE_ERROR_VALUE;

    PIMAGE_EXPORT_DIRECTORY expDir = (PIMAGE_EXPORT_DIRECTORY)(pData + expOff);
    ULONG nNames = expDir->NumberOfNames;
    ULONG funcOff = RvaToOffset(pnth, expDir->AddressOfFunctions, FileSize);
    ULONG ordOff  = RvaToOffset(pnth, expDir->AddressOfNameOrdinals, FileSize);
    ULONG namesOff= RvaToOffset(pnth, expDir->AddressOfNames, FileSize);

    if (funcOff == PE_ERROR_VALUE || ordOff == PE_ERROR_VALUE || namesOff == PE_ERROR_VALUE)
        return PE_ERROR_VALUE;

    ULONG*  funcs = (ULONG*)(pData + funcOff);
    USHORT* ords  = (USHORT*)(pData + ordOff);
    ULONG*  names = (ULONG*)(pData + namesOff);

    for (ULONG i = 0; i < nNames; i++)
    {
        ULONG nameOff = RvaToOffset(pnth, names[i], FileSize);
        if (nameOff == PE_ERROR_VALUE) continue;

        const char* curName = (const char*)(pData + nameOff);
        ULONG funcRva = funcs[ords[i]];
        if (funcRva >= expRva && funcRva < expRva + expSize) continue;

        if (strcmp(curName, ExportName) == 0)
            return RvaToOffset(pnth, funcRva, FileSize);
    }
    return PE_ERROR_VALUE;
}

static inline int GetExportSsdtIndex(const char* ExportName)
{
    if (!NT_SUCCESS(EnsureNtdllCached())) return -1;

    ULONG_PTR exportOffset = GetExportOffset(g_CachedNtdllBuffer, g_CachedNtdllSize, ExportName);
    if (exportOffset == PE_ERROR_VALUE) return -1;

    unsigned char* exportBytes = g_CachedNtdllBuffer + exportOffset;
    for (int i = 0; i < 32 && (exportOffset + i < g_CachedNtdllSize); i++)
    {
        if (exportBytes[i] == 0xC2 || exportBytes[i] == 0xC3) break;
        if (exportBytes[i] == 0xB8)
        {
            return *(int*)(exportBytes + i + 1);
        }
    }
    return -1;
}

static inline SSDTStruct* FindSSDT(VOID)
{
    static SSDTStruct* cachedSSDT = NULL;
    if (cachedSSDT) return cachedSSDT;

#ifndef _WIN64
    UNICODE_STRING routineName;
    RtlInitUnicodeString(&routineName, L"KeServiceDescriptorTable");
    cachedSSDT = (SSDTStruct*)MmGetSystemRoutineAddress(&routineName);
#else
    ULONG kernelSize = 0;
    ULONG_PTR kernelBase = (ULONG_PTR)GetKernelModuleBase(NULL, &kernelSize);
    if (!kernelBase || !kernelSize) return NULL;

    PIMAGE_NT_HEADERS ntHeaders = RtlImageNtHeader((PVOID)kernelBase);
    if (!ntHeaders) return NULL;

    PIMAGE_SECTION_HEADER textSection = NULL;
    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(ntHeaders);

    for (ULONG i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i)
    {
        char sectionName[IMAGE_SIZEOF_SHORT_NAME + 1];
        RtlCopyMemory(sectionName, section->Name, IMAGE_SIZEOF_SHORT_NAME);
        sectionName[IMAGE_SIZEOF_SHORT_NAME] = '\0';
        if (strncmp(sectionName, ".text", sizeof(".text") - 1) == 0)
        {
            textSection = section;
            break;
        }
        section++;
    }
    if (!textSection) return NULL;

    static const unsigned char KiPattern[] = {
        0x8B, 0xF8, 0xC1, 0xEF, 0x07, 0x83, 0xE7, 0x20,
        0x25, 0xFF, 0x0F, 0x00, 0x00
    };
    const ULONG sigSize = sizeof(KiPattern);
    ULONG kOffset;
    BOOLEAN found = FALSE;

    for (kOffset = 0; kOffset < textSection->Misc.VirtualSize - sigSize; kOffset++)
    {
        if (RtlCompareMemory(
            (unsigned char*)kernelBase + textSection->VirtualAddress + kOffset,
            KiPattern, sigSize) == sigSize)
        {
            found = TRUE;
            break;
        }
    }
    if (!found) return NULL;

    ULONG_PTR address = kernelBase + textSection->VirtualAddress + kOffset + sigSize;
    LONG relOffset = 0;
    if (*(unsigned char*)address == 0x4C &&
        *(unsigned char*)(address + 1) == 0x8D &&
        *(unsigned char*)(address + 2) == 0x15)
    {
        relOffset = *(LONG*)(address + 3);
    }
    if (!relOffset) return NULL;

    cachedSSDT = (SSDTStruct*)(address + relOffset + 7);
#endif
    return cachedSSDT;
}

static inline PVOID GetFunctionAddressFromSSDT(const char* ApiName)
{
    SSDTStruct* ssdTable = FindSSDT();
    if (!ssdTable || !ssdTable->pServiceTable) return NULL;

    int ssn = GetExportSsdtIndex(ApiName);
    if (ssn < 0 || (ULONG)ssn >= (ULONG)ssdTable->NumberOfServices)
        return NULL;

#ifdef _WIN64
    ULONG_PTR ssdtBase = (ULONG_PTR)ssdTable->pServiceTable;
    return (PVOID)((ssdTable->pServiceTable[ssn] >> 4) + ssdtBase);
#else
    return (PVOID)(ULONG_PTR)ssdTable->pServiceTable[ssn];
#endif
}
