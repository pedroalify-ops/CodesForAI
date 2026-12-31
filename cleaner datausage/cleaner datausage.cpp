#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <tlhelp32.h>
#include <iostream>
#include <string>
#include <vector>
#include <fstream>
#include <iomanip>
#include <ctime>
#include <esent.h>
#include <winternl.h>

#pragma comment(lib, "esent.lib")
#pragma comment(lib, "ntdll.lib")

#define SystemHandleInformation 16
#define STATUS_INFO_LENGTH_MISMATCH 0xC0000004

typedef struct _SYSTEM_HANDLE_ENTRY {
    USHORT ProcessId;
    USHORT CreatorBackTraceIndex;
    UCHAR  ObjectTypeNumber;
    UCHAR  Flags;
    USHORT Handle;
    PVOID  Object;
    ACCESS_MASK GrantedAccess;
} SYSTEM_HANDLE_ENTRY, *PSYSTEM_HANDLE_ENTRY;

typedef struct _SYSTEM_HANDLE_INFORMATION {
    ULONG HandleCount;
    SYSTEM_HANDLE_ENTRY Handles[1];
} SYSTEM_HANDLE_INFORMATION_T, *PSYSTEM_HANDLE_INFORMATION_T;

typedef struct _OBJECT_NAME_INFORMATION {
    UNICODE_STRING Name;
    WCHAR NameBuffer[1];
} OBJECT_NAME_INFORMATION, *POBJECT_NAME_INFORMATION;

typedef NTSTATUS(NTAPI* pNtQueryObject)(
    HANDLE Handle,
    ULONG ObjectInformationClass,
    PVOID ObjectInformation,
    ULONG ObjectInformationLength,
    PULONG ReturnLength
);

typedef NTSTATUS(NTAPI* pNtQuerySystemInformation)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

#define ObjectNameInformation 1

class SRUDBCleaner {
private:
    struct ObjectTypes {
        UCHAR fileType;
        UCHAR sectionType;
    };

    std::string m_sruPath;
    std::string m_targetProcess;
    JET_INSTANCE m_instance;
    JET_SESID m_sesid;
    JET_DBID m_dbid;
    int m_totalDeleted;
    ObjectTypes m_objTypes;

    struct SuspendedProcess {
        DWORD pid;
        std::vector<HANDLE> threads;
        HANDLE hProcess;
        std::vector<HANDLE> originalHandles;
        std::vector<HANDLE> duplicatedHandles;
    };

    std::vector<SuspendedProcess> m_suspended;

    const char* NETWORK_TABLES[5] = {
        "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}",
        "{DD6636C4-8929-4683-974E-22C046A43763}",
        "{973F5D5C-1D90-4944-BE8E-24B94231A174}",
        "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}",
        "{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}"
    };

    void Log(const std::string& msg) {
    }

    void LogError(const std::string& msg, JET_ERR err = 0) {
    }

    void LogSuccess(const std::string& msg) {
    }

    bool SuspendProcessThreads(DWORD pid, std::vector<HANDLE>& threadHandles) {
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) {
            LogError("Falha ao criar snapshot de threads");
            return false;
        }

        THREADENTRY32 te32;
        te32.dwSize = sizeof(THREADENTRY32);

        if (!Thread32First(hSnapshot, &te32)) {
            CloseHandle(hSnapshot);
            return false;
        }

        int count = 0;
        do {
            if (te32.th32OwnerProcessID == pid) {
                HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te32.th32ThreadID);
                if (hThread != NULL) {
                    if (SuspendThread(hThread) != (DWORD)-1) {
                        threadHandles.push_back(hThread);
                        count++;
                    }
                    else {
                        CloseHandle(hThread);
                    }
                }
            }
        } while (Thread32Next(hSnapshot, &te32));

        CloseHandle(hSnapshot);
        Log("Threads suspensas: " + std::to_string(count) + " (PID: " + std::to_string(pid) + ")");
        return count > 0;
    }

    void ResumeProcessThreads(std::vector<HANDLE>& threadHandles) {
        for (HANDLE hThread : threadHandles) {
            ResumeThread(hThread);
            CloseHandle(hThread);
        }
        threadHandles.clear();
    }

    struct QueryObjectContext {
        HANDLE handle;
        BYTE buffer[2048];
        ULONG returnLength;
        NTSTATUS status;
        pNtQueryObject queryFunc;
    };

    static DWORD WINAPI QueryObjectThread(LPVOID param) {
        QueryObjectContext* ctx = (QueryObjectContext*)param;
        ctx->status = ctx->queryFunc(ctx->handle, ObjectNameInformation,
                                     ctx->buffer, sizeof(ctx->buffer), &ctx->returnLength);
        return 0;
    }

    bool QueryObjectWithTimeout(pNtQueryObject queryFunc, HANDLE handle,
                                BYTE* outBuffer, ULONG bufSize, ULONG* outLength, DWORD timeoutMs = 100) {
        QueryObjectContext ctx = {};
        ctx.handle = handle;
        ctx.queryFunc = queryFunc;
        ctx.status = -1;

        HANDLE hThread = CreateThread(NULL, 0, QueryObjectThread, &ctx, 0, NULL);
        if (!hThread) return false;

        DWORD wait = WaitForSingleObject(hThread, timeoutMs);
        if (wait == WAIT_TIMEOUT) {
            TerminateThread(hThread, 0);
            CloseHandle(hThread);
            return false;
        }

        CloseHandle(hThread);

        if (ctx.status == 0) {
            memcpy(outBuffer, ctx.buffer, min(bufSize, sizeof(ctx.buffer)));
            if (outLength) *outLength = ctx.returnLength;
            return true;
        }
        return false;
    }

    ObjectTypes GetObjectTypes() {
        ObjectTypes types = { 0, 0 };

        HANDLE hFile = CreateFileA("C:\\Windows\\System32\\ntdll.dll",
            GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL, OPEN_EXISTING, 0, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return types;

        HANDLE hSection = CreateFileMappingA(hFile, NULL, PAGE_READONLY, 0, 0, NULL);

        HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
        auto NtQuerySystemInfo = (pNtQuerySystemInformation)GetProcAddress(hNtdll, "NtQuerySystemInformation");

        ULONG bufferSize = 4 * 1024 * 1024;
        PVOID buffer = VirtualAlloc(NULL, bufferSize, MEM_COMMIT, PAGE_READWRITE);
        if (!buffer) { CloseHandle(hSection); CloseHandle(hFile); return types; }

        NTSTATUS status;
        do {
            status = NtQuerySystemInfo(SystemHandleInformation, buffer, bufferSize, NULL);
            if (status == STATUS_INFO_LENGTH_MISMATCH) {
                VirtualFree(buffer, 0, MEM_RELEASE);
                bufferSize *= 2;
                buffer = VirtualAlloc(NULL, bufferSize, MEM_COMMIT, PAGE_READWRITE);
                if (!buffer) { CloseHandle(hSection); CloseHandle(hFile); return types; }
            }
        } while (status == STATUS_INFO_LENGTH_MISMATCH);

        if (status == 0) {
            PSYSTEM_HANDLE_INFORMATION_T handleInfo = (PSYSTEM_HANDLE_INFORMATION_T)buffer;
            DWORD myPid = GetCurrentProcessId();
            USHORT myFileHandle = (USHORT)(ULONG_PTR)hFile;
            USHORT mySectionHandle = (USHORT)(ULONG_PTR)hSection;

            for (ULONG i = 0; i < handleInfo->HandleCount; i++) {
                if (handleInfo->Handles[i].ProcessId == myPid) {
                    if (handleInfo->Handles[i].Handle == myFileHandle)
                        types.fileType = handleInfo->Handles[i].ObjectTypeNumber;
                    else if (handleInfo->Handles[i].Handle == mySectionHandle)
                        types.sectionType = handleInfo->Handles[i].ObjectTypeNumber;
                }
                if (types.fileType && types.sectionType) break;
            }
        }

        VirtualFree(buffer, 0, MEM_RELEASE);
        if (hSection) CloseHandle(hSection);
        CloseHandle(hFile);
        return types;
    }

    std::vector<std::pair<DWORD, HANDLE>> FindProcessesWithSRUDB() {
        std::vector<std::pair<DWORD, HANDLE>> results;

        HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
        if (!hNtdll) return results;

        auto NtQuerySystemInfo = (pNtQuerySystemInformation)GetProcAddress(hNtdll, "NtQuerySystemInformation");
        auto NtQueryObj = (pNtQueryObject)GetProcAddress(hNtdll, "NtQueryObject");

        if (!NtQuerySystemInfo || !NtQueryObj) {
            LogError("Falha ao obter funcoes do ntdll");
            return results;
        }

        ObjectTypes objTypes = GetObjectTypes();
        m_objTypes = objTypes;
        if (objTypes.fileType == 0) {
            LogError("Nao foi possivel determinar File type number");
            return results;
        }
        Log("File ObjectType = " + std::to_string(objTypes.fileType) +
            " | Section ObjectType = " + std::to_string(objTypes.sectionType));

        ULONG bufferSize = 4 * 1024 * 1024;
        PVOID buffer = nullptr;
        NTSTATUS status;

        do {
            buffer = VirtualAlloc(NULL, bufferSize, MEM_COMMIT, PAGE_READWRITE);
            if (!buffer) return results;

            status = NtQuerySystemInfo(SystemHandleInformation, buffer, bufferSize, NULL);
            if (status == STATUS_INFO_LENGTH_MISMATCH) {
                VirtualFree(buffer, 0, MEM_RELEASE);
                bufferSize *= 2;
                buffer = nullptr;
            }
        } while (status == STATUS_INFO_LENGTH_MISMATCH && bufferSize < 256 * 1024 * 1024);

        if (status != 0) {
            if (buffer) VirtualFree(buffer, 0, MEM_RELEASE);
            LogError("NtQuerySystemInformation falhou");
            return results;
        }

        PSYSTEM_HANDLE_INFORMATION_T handleInfo = (PSYSTEM_HANDLE_INFORMATION_T)buffer;
        DWORD myPid = GetCurrentProcessId();

        std::wstring targetDir = L"\\sru\\";

        ULONG fileHandleCount = 0;
        for (ULONG i = 0; i < handleInfo->HandleCount; i++) {
            if (handleInfo->Handles[i].ObjectTypeNumber == objTypes.fileType ||
                handleInfo->Handles[i].ObjectTypeNumber == objTypes.sectionType)
                fileHandleCount++;
        }

        Log("Total handles: " + std::to_string(handleInfo->HandleCount) +
            " | File+Section handles: " + std::to_string(fileHandleCount));

        for (ULONG i = 0; i < handleInfo->HandleCount; i++) {
            SYSTEM_HANDLE_ENTRY& entry = handleInfo->Handles[i];

            if (entry.ObjectTypeNumber != objTypes.fileType &&
                entry.ObjectTypeNumber != objTypes.sectionType) continue;
            if (entry.ProcessId == myPid) continue;
            if (entry.ProcessId == 0 || entry.ProcessId == 4) continue;

            HANDLE hProcess = OpenProcess(PROCESS_DUP_HANDLE, FALSE, entry.ProcessId);
            if (!hProcess) continue;

            HANDLE dupHandle = NULL;
            if (!DuplicateHandle(hProcess, (HANDLE)(ULONG_PTR)entry.Handle,
                                GetCurrentProcess(), &dupHandle, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                CloseHandle(hProcess);
                continue;
            }

            if (entry.ObjectTypeNumber == objTypes.fileType) {
                DWORD fType = GetFileType(dupHandle);
                if (fType != FILE_TYPE_DISK) {
                    CloseHandle(dupHandle);
                    CloseHandle(hProcess);
                    continue;
                }
            }

            BYTE nameBuffer[2048] = { 0 };
            ULONG returnLength = 0;

            if (!QueryObjectWithTimeout(NtQueryObj, dupHandle, nameBuffer, sizeof(nameBuffer), &returnLength, 150)) {
                CloseHandle(dupHandle);
                CloseHandle(hProcess);
                continue;
            }

            POBJECT_NAME_INFORMATION nameInfo = (POBJECT_NAME_INFORMATION)nameBuffer;
            if (nameInfo->Name.Length > 0 && nameInfo->Name.Buffer != NULL) {
                std::wstring handleName(nameInfo->Name.Buffer, nameInfo->Name.Length / sizeof(WCHAR));

                std::wstring handleNameLower = handleName;
                for (auto& c : handleNameLower) c = towlower(c);

                if (handleNameLower.find(targetDir) != std::wstring::npos) {
                    std::string typeStr = (entry.ObjectTypeNumber == objTypes.sectionType) ? "Section" : "File";
                    Log("Handle SRU (" + typeStr + ") encontrado - PID: " + std::to_string(entry.ProcessId) +
                        " Handle: 0x" + std::to_string(entry.Handle));
                    results.push_back({ entry.ProcessId, (HANDLE)(ULONG_PTR)entry.Handle });
                }
            }

            CloseHandle(dupHandle);
            CloseHandle(hProcess);
        }

        VirtualFree(buffer, 0, MEM_RELEASE);
        return results;
    }

    bool SuspendAndCloseHandles(DWORD pid, const std::vector<HANDLE>& remoteHandles) {
        SuspendedProcess sp = {};
        sp.pid = pid;

        sp.hProcess = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_SUSPEND_RESUME | PROCESS_QUERY_INFORMATION,
                                  FALSE, pid);
        if (!sp.hProcess) {
            LogError("Falha ao abrir processo PID " + std::to_string(pid) + ": " + std::to_string(GetLastError()));
            return false;
        }

        if (!SuspendProcessThreads(pid, sp.threads)) {
            CloseHandle(sp.hProcess);
            return false;
        }

        Sleep(500);

        for (HANDLE remoteHandle : remoteHandles) {
            HANDLE dupHandle = NULL;
            if (!DuplicateHandle(sp.hProcess, remoteHandle,
                                GetCurrentProcess(), &dupHandle,
                                0, FALSE, DUPLICATE_SAME_ACCESS)) {
                continue;
            }
            sp.duplicatedHandles.push_back(dupHandle);
            sp.originalHandles.push_back(remoteHandle);

            HANDLE dummy = NULL;
            if (DuplicateHandle(sp.hProcess, remoteHandle,
                               GetCurrentProcess(), &dummy,
                               0, FALSE, DUPLICATE_CLOSE_SOURCE)) {
                if (dummy) CloseHandle(dummy);
            }
        }

        Log("File handles fechados: " + std::to_string(sp.duplicatedHandles.size()));

        if (m_objTypes.sectionType != 0) {
            int extraClosed = CloseAllSectionsForPid(pid, sp);
            Log("Extra File+Section handles fechados: " + std::to_string(extraClosed));
        }

        m_suspended.push_back(sp);
        return true;
    }

    int CloseAllSectionsForPid(DWORD pid, SuspendedProcess& sp) {
        HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
        auto NtQuerySystemInfo = (pNtQuerySystemInformation)GetProcAddress(hNtdll, "NtQuerySystemInformation");
        if (!NtQuerySystemInfo) return 0;

        ULONG bufferSize = 4 * 1024 * 1024;
        PVOID buffer = nullptr;
        NTSTATUS status;

        do {
            buffer = VirtualAlloc(NULL, bufferSize, MEM_COMMIT, PAGE_READWRITE);
            if (!buffer) return 0;
            status = NtQuerySystemInfo(SystemHandleInformation, buffer, bufferSize, NULL);
            if (status == STATUS_INFO_LENGTH_MISMATCH) {
                VirtualFree(buffer, 0, MEM_RELEASE);
                bufferSize *= 2;
                buffer = nullptr;
            }
        } while (status == STATUS_INFO_LENGTH_MISMATCH && bufferSize < 256 * 1024 * 1024);

        if (status != 0) {
            if (buffer) VirtualFree(buffer, 0, MEM_RELEASE);
            return 0;
        }

        PSYSTEM_HANDLE_INFORMATION_T handleInfo = (PSYSTEM_HANDLE_INFORMATION_T)buffer;
        int closed = 0;

        for (ULONG i = 0; i < handleInfo->HandleCount; i++) {
            SYSTEM_HANDLE_ENTRY& entry = handleInfo->Handles[i];

            if (entry.ProcessId != pid) continue;
            if (entry.ObjectTypeNumber != m_objTypes.sectionType &&
                entry.ObjectTypeNumber != m_objTypes.fileType) continue;

            HANDLE remoteHandle = (HANDLE)(ULONG_PTR)entry.Handle;

            bool alreadyClosed = false;
            for (HANDLE h : sp.originalHandles) {
                if (h == remoteHandle) { alreadyClosed = true; break; }
            }
            if (alreadyClosed) continue;

            HANDLE dupHandle = NULL;
            if (!DuplicateHandle(sp.hProcess, remoteHandle,
                                GetCurrentProcess(), &dupHandle,
                                0, FALSE, DUPLICATE_SAME_ACCESS)) {
                continue;
            }
            sp.duplicatedHandles.push_back(dupHandle);
            sp.originalHandles.push_back(remoteHandle);

            HANDLE dummy = NULL;
            if (DuplicateHandle(sp.hProcess, remoteHandle,
                               GetCurrentProcess(), &dummy,
                               0, FALSE, DUPLICATE_CLOSE_SOURCE)) {
                if (dummy) CloseHandle(dummy);
                closed++;
            }
        }

        VirtualFree(buffer, 0, MEM_RELEASE);
        return closed;
    }

    void RestoreAndResume() {
        for (auto& sp : m_suspended) {
            for (HANDLE dupHandle : sp.duplicatedHandles) {
                HANDLE restoredHandle = NULL;
                DuplicateHandle(GetCurrentProcess(), dupHandle,
                               sp.hProcess, &restoredHandle,
                               0, FALSE, DUPLICATE_SAME_ACCESS);
                CloseHandle(dupHandle);
            }
            LogSuccess("Handles restaurados no processo PID " + std::to_string(sp.pid));

            ResumeProcessThreads(sp.threads);
            Log("Threads resumidas (PID " + std::to_string(sp.pid) + ")");
            CloseHandle(sp.hProcess);
        }
        m_suspended.clear();
    }

    bool PatchDatabaseCleanShutdown() {
        HANDLE hFile = INVALID_HANDLE_VALUE;

        if (!m_suspended.empty() && !m_suspended[0].duplicatedHandles.empty()) {
            hFile = m_suspended[0].duplicatedHandles[0];
        }

        bool ownHandle = false;
        if (hFile == INVALID_HANDLE_VALUE) {
            hFile = CreateFileA(m_sruPath.c_str(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hFile == INVALID_HANDLE_VALUE) {
                LogError("Nao foi possivel abrir SRUDB para patch: " + std::to_string(GetLastError()));
                return false;
            }
            ownHandle = true;
        }

        DWORD pageSize = 16384;
        std::vector<BYTE> page(pageSize);
        DWORD bytesRead = 0;

        LARGE_INTEGER pos = {};
        SetFilePointerEx(hFile, pos, NULL, FILE_BEGIN);

        if (!ReadFile(hFile, page.data(), pageSize, &bytesRead, NULL) || bytesRead < pageSize) {
            if (ownHandle) CloseHandle(hFile);
            LogError("Falha ao ler header page");
            return false;
        }

        DWORD* header = (DWORD*)page.data();
        DWORD dbState = header[52 / 4];

        if (dbState == 3) {
            if (ownHandle) CloseHandle(hFile);
            Log("Banco ja esta em clean shutdown state");
            return true;
        }

        Log("Database state atual: " + std::to_string(dbState) + " -> patching para 3 (CleanShutdown)");

        header[52 / 4] = 3;

        DWORD checksum = 0x89ABCDEF;
        for (DWORD i = 1; i < pageSize / 4; i++) {
            checksum ^= header[i];
        }
        header[0] = checksum;

        SetFilePointerEx(hFile, pos, NULL, FILE_BEGIN);
        DWORD bytesWritten = 0;
        if (!WriteFile(hFile, page.data(), pageSize, &bytesWritten, NULL)) {
            if (ownHandle) CloseHandle(hFile);
            LogError("Falha ao escrever header patched: " + std::to_string(GetLastError()));
            return false;
        }

        FlushFileBuffers(hFile);
        if (ownHandle) CloseHandle(hFile);
        LogSuccess("Database header patched para clean shutdown");
        return true;
    }

    void DeleteTransactionLogs() {
        std::string sruDir = m_sruPath.substr(0, m_sruPath.find_last_of("\\/"));


        WIN32_FIND_DATAA fd;
        std::string searchPath = sruDir + "\\*.log";
        HANDLE hFind = FindFirstFileA(searchPath.c_str(), &fd);

        int deleted = 0;
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                std::string fullPath = sruDir + "\\" + fd.cFileName;
                if (DeleteFileA(fullPath.c_str())) deleted++;
            } while (FindNextFileA(hFind, &fd));
            FindClose(hFind);
        }

        std::string chkPath = sruDir + "\\SRU.chk";
        DeleteFileA(chkPath.c_str());

        searchPath = sruDir + "\\*.jrs";
        hFind = FindFirstFileA(searchPath.c_str(), &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                std::string fullPath = sruDir + "\\" + fd.cFileName;
                if (DeleteFileA(fullPath.c_str())) deleted++;
            } while (FindNextFileA(hFind, &fd));
            FindClose(hFind);
        }

        if (deleted > 0)
            Log("Arquivos de log/checkpoint deletados: " + std::to_string(deleted));
    }

    bool InitializeJET() {
        JET_ERR err;

        err = JetCreateInstanceA(&m_instance, "SRUCleaner");
        if (err != JET_errSuccess) {
            LogError("JetCreateInstance falhou", err);
            return false;
        }

        std::string sruDir = m_sruPath.substr(0, m_sruPath.find_last_of("\\/")) + "\\";

        JetSetSystemParameterA(&m_instance, JET_sesidNil, JET_paramLogFilePath, 0, sruDir.c_str());
        JetSetSystemParameterA(&m_instance, JET_sesidNil, JET_paramSystemPath, 0, sruDir.c_str());
        JetSetSystemParameterA(&m_instance, JET_sesidNil, JET_paramTempPath, 0, sruDir.c_str());
        JetSetSystemParameterA(&m_instance, JET_sesidNil, JET_paramRecovery, 0, "Off");
        JetSetSystemParameterA(&m_instance, JET_sesidNil, JET_paramDatabasePageSize, 16384, NULL);
        JetSetSystemParameterA(&m_instance, JET_sesidNil, JET_paramCircularLog, 1, NULL);
        JetSetSystemParameterA(&m_instance, JET_sesidNil, JET_paramNoInformationEvent, 1, NULL);
        JetSetSystemParameterA(&m_instance, JET_sesidNil, JET_paramEventLoggingLevel, 0, NULL);

        err = JetInit(&m_instance);
        if (err != JET_errSuccess) {
            LogError("JetInit falhou", err);
            return false;
        }

        err = JetBeginSessionA(m_instance, &m_sesid, NULL, NULL);
        if (err != JET_errSuccess) {
            LogError("JetBeginSession falhou", err);
            JetTerm(m_instance);
            return false;
        }

        LogSuccess("JET Engine inicializada");
        return true;
    }

    bool OpenDatabase() {
        JET_ERR err;

        err = JetAttachDatabaseA(m_sesid, m_sruPath.c_str(), 0);
        if (err != JET_errSuccess) {
            LogError("JetAttachDatabase falhou", err);
            return false;
        }

        err = JetOpenDatabaseA(m_sesid, m_sruPath.c_str(), NULL, &m_dbid, 0);
        if (err != JET_errSuccess) {
            LogError("JetOpenDatabase falhou", err);
            JetDetachDatabaseA(m_sesid, m_sruPath.c_str());
            return false;
        }

        LogSuccess("SRUDB aberto para escrita");
        return true;
    }

    std::vector<int> ResolveAppIds() {
        std::vector<int> appIds;
        JET_ERR err;
        JET_TABLEID tableid;

        err = JetOpenTableA(m_sesid, m_dbid, "SruDbIdMapTable", NULL, 0, 0, &tableid);
        if (err != JET_errSuccess) {
            LogError("Nao foi possivel abrir SruDbIdMapTable", err);
            return appIds;
        }

        JET_COLUMNDEF colDefId = { sizeof(JET_COLUMNDEF) };
        JET_COLUMNDEF colDefBlob = { sizeof(JET_COLUMNDEF) };
        JET_COLUMNID colIdIndex, colIdBlob;

        err = JetGetTableColumnInfoA(m_sesid, tableid, "IdIndex", &colDefId, sizeof(colDefId), JET_ColInfo);
        if (err != JET_errSuccess) {
            JetCloseTable(m_sesid, tableid);
            return appIds;
        }
        colIdIndex = colDefId.columnid;

        err = JetGetTableColumnInfoA(m_sesid, tableid, "IdBlob", &colDefBlob, sizeof(colDefBlob), JET_ColInfo);
        if (err != JET_errSuccess) {
            JetCloseTable(m_sesid, tableid);
            return appIds;
        }
        colIdBlob = colDefBlob.columnid;

        err = JetMove(m_sesid, tableid, JET_MoveFirst, 0);
        while (err == JET_errSuccess) {
            char blobBuffer[1024] = { 0 };
            unsigned long blobSize = 0;

            err = JetRetrieveColumn(m_sesid, tableid, colIdBlob, blobBuffer, sizeof(blobBuffer) - 2, &blobSize, 0, NULL);
            if (err == JET_errSuccess && blobSize > 0) {
                std::wstring wBlob((wchar_t*)blobBuffer, blobSize / sizeof(wchar_t));
                std::string blob;
                for (wchar_t wc : wBlob) {
                    if (wc > 0 && wc < 128) blob += (char)wc;
                }

                std::string narrowBlob(blobBuffer, blobSize);

                std::string targetLower = m_targetProcess;
                std::string blobLower = blob;
                std::string narrowLower = narrowBlob;

                for (auto& c : targetLower) c = (char)tolower(c);
                for (auto& c : blobLower) c = (char)tolower(c);
                for (auto& c : narrowLower) c = (char)tolower(c);

                if (blobLower.find(targetLower) != std::string::npos ||
                    narrowLower.find(targetLower) != std::string::npos) {

                    int idIndex = 0;
                    unsigned long idSize = 0;
                    JET_ERR e2 = JetRetrieveColumn(m_sesid, tableid, colIdIndex, &idIndex, sizeof(idIndex), &idSize, 0, NULL);
                    if (e2 == JET_errSuccess) {
                        appIds.push_back(idIndex);
                        Log("App encontrado: ID=" + std::to_string(idIndex) + " -> " + blob);
                    }
                }
            }

            err = JetMove(m_sesid, tableid, JET_MoveNext, 0);
        }

        JetCloseTable(m_sesid, tableid);

        if (appIds.empty())
            Log("Nenhum registro encontrado para: " + m_targetProcess);
        else
            LogSuccess("IDs encontrados: " + std::to_string(appIds.size()));

        return appIds;
    }

    int DeleteFromTable(const char* tableName, const std::vector<int>& appIds) {
        JET_ERR err;
        JET_TABLEID tableid;
        int deletedCount = 0;

        err = JetOpenTableA(m_sesid, m_dbid, tableName, NULL, 0, 0, &tableid);
        if (err != JET_errSuccess) return 0;

        JET_COLUMNDEF colDef = { sizeof(JET_COLUMNDEF) };
        JET_COLUMNID colAppId;

        err = JetGetTableColumnInfoA(m_sesid, tableid, "AppId", &colDef, sizeof(colDef), JET_ColInfo);
        if (err != JET_errSuccess) {
            err = JetGetTableColumnInfoA(m_sesid, tableid, "App", &colDef, sizeof(colDef), JET_ColInfo);
            if (err != JET_errSuccess) {
                JetCloseTable(m_sesid, tableid);
                return 0;
            }
        }
        colAppId = colDef.columnid;

        err = JetMove(m_sesid, tableid, JET_MoveFirst, 0);
        while (err == JET_errSuccess) {
            int appId = 0;
            unsigned long size = 0;

            JET_ERR retErr = JetRetrieveColumn(m_sesid, tableid, colAppId, &appId, sizeof(appId), &size, 0, NULL);
            if (retErr == JET_errSuccess) {
                for (int targetId : appIds) {
                    if (appId == targetId) {
                        JET_ERR delErr = JetBeginTransaction(m_sesid);
                        if (delErr == JET_errSuccess) {
                            delErr = JetDelete(m_sesid, tableid);
                            if (delErr == JET_errSuccess) {
                                JetCommitTransaction(m_sesid, 0);
                                deletedCount++;
                            }
                            else {
                                JetRollback(m_sesid, 0);
                            }
                        }
                        break;
                    }
                }
            }

            err = JetMove(m_sesid, tableid, JET_MoveNext, 0);
        }

        JetCloseTable(m_sesid, tableid);
        return deletedCount;
    }

    int DeleteFromIdMap(const std::vector<int>& appIds) {
        JET_ERR err;
        JET_TABLEID tableid;
        int deletedCount = 0;

        err = JetOpenTableA(m_sesid, m_dbid, "SruDbIdMapTable", NULL, 0, 0, &tableid);
        if (err != JET_errSuccess) return 0;

        JET_COLUMNDEF colDef = { sizeof(JET_COLUMNDEF) };
        JET_COLUMNID colIdIndex;

        err = JetGetTableColumnInfoA(m_sesid, tableid, "IdIndex", &colDef, sizeof(colDef), JET_ColInfo);
        if (err != JET_errSuccess) {
            JetCloseTable(m_sesid, tableid);
            return 0;
        }
        colIdIndex = colDef.columnid;

        err = JetMove(m_sesid, tableid, JET_MoveFirst, 0);
        while (err == JET_errSuccess) {
            int idIndex = 0;
            unsigned long size = 0;

            JET_ERR retErr = JetRetrieveColumn(m_sesid, tableid, colIdIndex, &idIndex, sizeof(idIndex), &size, 0, NULL);
            if (retErr == JET_errSuccess) {
                for (int targetId : appIds) {
                    if (idIndex == targetId) {
                        JET_ERR delErr = JetBeginTransaction(m_sesid);
                        if (delErr == JET_errSuccess) {
                            delErr = JetDelete(m_sesid, tableid);
                            if (delErr == JET_errSuccess) {
                                JetCommitTransaction(m_sesid, 0);
                                deletedCount++;
                            }
                            else {
                                JetRollback(m_sesid, 0);
                            }
                        }
                        break;
                    }
                }
            }

            err = JetMove(m_sesid, tableid, JET_MoveNext, 0);
        }

        JetCloseTable(m_sesid, tableid);
        return deletedCount;
    }

    void CloseDatabase() {
        if (m_dbid != JET_dbidNil) {
            JetCloseDatabase(m_sesid, m_dbid, 0);
            JetDetachDatabaseA(m_sesid, m_sruPath.c_str());
            m_dbid = JET_dbidNil;
        }
        if (m_sesid != JET_sesidNil) {
            JetEndSession(m_sesid, 0);
            m_sesid = JET_sesidNil;
        }
        if (m_instance != JET_instanceNil) {
            JetTerm2(m_instance, JET_bitTermComplete);
            m_instance = JET_instanceNil;
        }
    }

    bool EnableDebugPrivilege() {
        HANDLE hToken;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
            return false;

        LUID luid;
        if (!LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &luid)) {
            CloseHandle(hToken);
            return false;
        }

        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

        BOOL result = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
        CloseHandle(hToken);

        return result && GetLastError() == ERROR_SUCCESS;
    }

public:
    SRUDBCleaner(const std::string& targetProcess,
                 const std::string& sruPath = "C:\\Windows\\System32\\sru\\SRUDB.dat")
        : m_targetProcess(targetProcess)
        , m_sruPath(sruPath)
        , m_instance(JET_instanceNil)
        , m_sesid(JET_sesidNil)
        , m_dbid(JET_dbidNil)
        , m_totalDeleted(0)
        , m_objTypes({0, 0})
    {
    }

    ~SRUDBCleaner() {
        CloseDatabase();
        if (!m_suspended.empty()) {
            RestoreAndResume();
        }
    }

    bool Execute() {
        if (!IsElevated()) return false;
        if (!EnableDebugPrivilege()) return false;

        Log("Procurando processos com handle para SRUDB.dat...");
        auto handleList = FindProcessesWithSRUDB();

        if (handleList.empty()) {
            LogError("Nenhum processo com SRUDB.dat aberto encontrado");
            Log("Tentando abrir diretamente (arquivo pode nao estar em uso)...");
        }
        else {
            LogSuccess("Encontrados " + std::to_string(handleList.size()) + " handles para SRUDB.dat");

            std::vector<std::pair<DWORD, std::vector<HANDLE>>> grouped;
            for (auto& [pid, handle] : handleList) {
                bool found = false;
                for (auto& [gpid, ghandles] : grouped) {
                    if (gpid == pid) {
                        ghandles.push_back(handle);
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    grouped.push_back({ pid, {handle} });
                }
            }

            for (auto& [pid, handles] : grouped) {
                Log("Suspendendo PID " + std::to_string(pid) + " e fechando " + std::to_string(handles.size()) + " handles...");
                if (!SuspendAndCloseHandles(pid, handles)) {
                    LogError("Falha ao processar PID " + std::to_string(pid));
                    RestoreAndResume();
                    return false;
                }
            }
        }

        Sleep(1000);

        Log("Removendo transaction logs (forcar clean state)...");
        DeleteTransactionLogs();

        std::string originalPath = m_sruPath;
        bool serviceStopped = false;

        Log("Patching database header...");
        if (!PatchDatabaseCleanShutdown()) {
            Log("Arquivo ainda lockado pelo kernel. Parando servico DPS...");
            RestoreAndResume();
            system("net stop DPS /y >nul 2>&1");
            serviceStopped = true;
            Sleep(2000);
            DeleteTransactionLogs();
            PatchDatabaseCleanShutdown();
        }

        Log("Inicializando JET Engine...");
        if (!InitializeJET()) {
            LogError("Falha ao inicializar JET");
            if (serviceStopped) system("net start DPS >nul 2>&1");
            else RestoreAndResume();
            return false;
        }

        Log("Abrindo banco de dados...");
        if (!OpenDatabase()) {
            LogError("Falha ao abrir SRUDB");
            CloseDatabase();
            if (serviceStopped) system("net start DPS >nul 2>&1");
            else RestoreAndResume();
            return false;
        }

        Log("Resolvendo IDs do processo na tabela de mapeamento...");
        std::vector<int> appIds = ResolveAppIds();

        if (appIds.empty()) {
            Log("Processo nao encontrado no SRUDB.");
            CloseDatabase();
            RestoreAndResume();
            return true;
        }

        Log("Deletando registros de uso de dados...");
        for (int i = 0; i < 5; i++) {
            int deleted = DeleteFromTable(NETWORK_TABLES[i], appIds);
            if (deleted > 0) {
                LogSuccess("  " + std::string(NETWORK_TABLES[i]) + ": " + std::to_string(deleted) + " rows");
                m_totalDeleted += deleted;
            }
        }

        Log("Removendo do mapa de IDs...");
        int mapDeleted = DeleteFromIdMap(appIds);
        if (mapDeleted > 0) {
            LogSuccess("  SruDbIdMapTable: " + std::to_string(mapDeleted) + " entradas");
            m_totalDeleted += mapDeleted;
        }

        Log("Fechando banco de dados...");
        CloseDatabase();

        Log("Limpando transaction logs finais...");
        DeleteTransactionLogs();

        if (serviceStopped) {
            Log("Reiniciando servico DPS...");
            system("net start DPS >nul 2>&1");
        }
        else {
            Log("Restaurando handles e resumindo processos...");
            RestoreAndResume();
        }

        return true;
    }

    int GetTotalDeleted() const { return m_totalDeleted; }

    static bool IsElevated() {
        HANDLE hToken = NULL;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
            return false;

        TOKEN_ELEVATION elevation;
        DWORD size = sizeof(TOKEN_ELEVATION);
        BOOL result = GetTokenInformation(hToken, TokenElevation, &elevation, size, &size);
        CloseHandle(hToken);

        return result && elevation.TokenIsElevated;
    }
};

int main(int argc, char* argv[]) {
    std::string targetProcess;
    std::string sruPath = "C:\\Windows\\System32\\sru\\SRUDB.dat";

    if (argc >= 2) {
        targetProcess = argv[1];
    }
    else {
        std::cout << "Digite o nome do processo alvo: ";
        std::getline(std::cin, targetProcess);
        if (targetProcess.empty()) return 1;
    }

    if (argc >= 3) {
        sruPath = argv[2];
    }

    SRUDBCleaner cleaner(targetProcess, sruPath);
    bool success = cleaner.Execute();

    if (success && cleaner.GetTotalDeleted() > 0) {
        std::cout << "Concluido: " << cleaner.GetTotalDeleted() << " registros removidos." << std::endl;
    }
    else if (success) {
        std::cout << "Nenhum registro encontrado para " << targetProcess << "." << std::endl;
    }
    else {
        std::cout << "Falhou." << std::endl;
    }

    return success ? 0 : 1;
}
