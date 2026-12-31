#pragma once

#include <windows.h>
#include <winevt.h>
#include <string>
#include <vector>
#include <set>

#ifndef EVTX_SKIP_NT_DECLS
extern "C" {
    NTSTATUS NTAPI NtSuspendProcess(HANDLE);
    NTSTATUS NTAPI NtResumeProcess(HANDLE);
    NTSTATUS NTAPI NtDuplicateObject(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
    NTSTATUS NTAPI NtQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);
    NTSTATUS NTAPI NtQueryObject(HANDLE, ULONG, PVOID, ULONG, PULONG);
}
#endif

#ifndef NT_SUCCESS
#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)
#endif

#define stlen ((NTSTATUS)0xC0000004L)
#define hcls  16
#define ocls  1

typedef struct _ustr {
    USHORT len;
    USHORT max;
    PWSTR  buf;
} ustr;

typedef struct _he {
    USHORT pid;
    USHORT bti;
    UCHAR  oti;
    UCHAR  attr;
    USHORT val;
    PVOID  obj;
    ULONG  acc;
} he;

typedef struct _hi {
    ULONG cnt;
    he    ent[1];
} hi;

#pragma pack(push, 1)

struct fh {
    CHAR   magic[8];
    UINT64 fchunk;
    UINT64 lchunk;
    UINT64 nrid;
    UINT32 hsz;
    UINT16 minor;
    UINT16 major;
    UINT16 hbsz;
    UINT16 cnt;
    BYTE   rsv[76];
    UINT32 flags;
    UINT32 crc;
};

struct ch {
    CHAR   magic[8];
    UINT64 frn;
    UINT64 lrn;
    UINT64 fri;
    UINT64 lri;
    UINT32 hsz;
    UINT32 ldo;
    UINT32 fso;
    UINT32 rcrc;
    BYTE   rsv[64];
    UINT32 flags;
    UINT32 crc;
};

struct rh {
    UINT32 magic;
    UINT32 sz;
    UINT64 rid;
    UINT64 ts;
};

#pragma pack(pop)

class evtx {
public:
    evtx();
    ~evtx();

    bool abre(const std::wstring& c);
    bool abre();
    int  limpa(const std::wstring& kw);
    int  limpa(const std::wstring& a, const std::wstring& b);
    int  limpa(const std::vector<std::wstring>& kws);
    void espera(DWORD ms = 5000);
    void fecha();

    bool pronto() const { return ok; }

private:
    bool         ok;
    DWORD        pid;
    HANDLE       hproc;
    HANDLE       hevt;
    std::wstring canal;

    bool   priv();
    DWORD  pid_ev();
    HANDLE dup_hdl(const std::wstring& sub);

    UINT32 ctab[256];
    void   init_crc();
    UINT32 crc(const BYTE* d, size_t n, UINT32 init = 0xFFFFFFFF);
    UINT32 crcp(const BYTE* d, size_t n, UINT32 c = 0xFFFFFFFF);
    void   crc_ch(BYTE* c);
    void   crc_fh(BYTE* d);

    std::set<UINT64> ids(const std::vector<std::wstring>& kw, int mode);
    int  patch_ch(BYTE* c, const std::set<UINT64>& tg, const std::vector<std::wstring>& kws, UINT64& new_lri_out);
    void renumber(BYTE* data, size_t total, UINT64& out_last_rid);
    bool patch_counter(UINT64 old_ctr, UINT64 new_ctr);
    int  proc(const std::set<UINT64>& tg, const std::vector<std::wstring>& kws);
    static int patch_kw(BYTE* payload, UINT32 size, const std::vector<std::wstring>& kws);
    static int zero_ts (BYTE* payload, UINT32 psz,  UINT64 ts);

    static bool  tem(const std::wstring& hay, const std::wstring& ndl);
    std::wstring sub_hdl(const std::wstring& c);
};
