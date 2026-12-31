#include <Windows.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#include <psapi.h>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>
#include <algorithm>
#include <cstdlib>
#include "netview.h"

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "psapi.lib")

static std::wstring Ipv4ToString(DWORD Addr)
{
    wchar_t Buf[INET_ADDRSTRLEN];
    IN_ADDR A;
    A.s_addr = Addr;
    InetNtopW(AF_INET, &A, Buf, INET_ADDRSTRLEN);
    return Buf;
}

static std::wstring Ipv6ToString(const UCHAR* Addr)
{
    wchar_t Buf[INET6_ADDRSTRLEN];
    InetNtopW(AF_INET6, Addr, Buf, INET6_ADDRSTRLEN);
    return Buf;
}

std::wstring GetProcessName(DWORD Pid)
{
    if (Pid == 0) return L"System Idle";
    if (Pid == 4) return L"System";
    HANDLE H = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, Pid);
    if (!H) return L"";
    wchar_t Path[MAX_PATH] = {};
    DWORD PathLen = MAX_PATH;
    QueryFullProcessImageNameW(H, 0, Path, &PathLen);
    CloseHandle(H);
    std::wstring Full = Path;
    auto Slash = Full.rfind(L'\\');
    return (Slash != std::wstring::npos) ? Full.substr(Slash + 1) : Full;
}

std::vector<NetConn> GetTcpConnections()
{
    std::vector<NetConn> Result;
    DWORD BufLen = 0;
    GetExtendedTcpTable(nullptr, &BufLen, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);

    auto* Table = static_cast<MIB_TCPTABLE_OWNER_PID*>(std::malloc(BufLen));
    if (!Table) return Result;

    if (GetExtendedTcpTable(Table, &BufLen, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR)
    {
        for (DWORD I = 0; I < Table->dwNumEntries; I++)
        {
            const auto& Row = Table->table[I];
            NetConn C = {};
            C.Proto      = Protocol::TcpV4;
            C.LocalAddr  = Ipv4ToString(Row.dwLocalAddr);
            C.LocalPort  = ntohs(static_cast<USHORT>(Row.dwLocalPort));
            C.RemoteAddr = Ipv4ToString(Row.dwRemoteAddr);
            C.RemotePort = ntohs(static_cast<USHORT>(Row.dwRemotePort));
            C.State      = static_cast<ConnState>(Row.dwState - 1);
            C.Pid        = Row.dwOwningPid;
            Result.push_back(C);
        }
    }

    std::free(Table);
    return Result;
}

std::vector<NetConn> GetTcpV6Connections()
{
    std::vector<NetConn> Result;
    DWORD BufLen = 0;
    GetExtendedTcpTable(nullptr, &BufLen, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);

    auto* Table = static_cast<MIB_TCP6TABLE_OWNER_PID*>(std::malloc(BufLen));
    if (!Table) return Result;

    if (GetExtendedTcpTable(Table, &BufLen, TRUE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR)
    {
        for (DWORD I = 0; I < Table->dwNumEntries; I++)
        {
            const auto& Row = Table->table[I];
            NetConn C = {};
            C.Proto      = Protocol::TcpV6;
            C.LocalAddr  = Ipv6ToString(Row.ucLocalAddr);
            C.LocalPort  = ntohs(static_cast<USHORT>(Row.dwLocalPort));
            C.RemoteAddr = Ipv6ToString(Row.ucRemoteAddr);
            C.RemotePort = ntohs(static_cast<USHORT>(Row.dwRemotePort));
            C.State      = static_cast<ConnState>(Row.dwState - 1);
            C.Pid        = Row.dwOwningPid;
            Result.push_back(C);
        }
    }

    std::free(Table);
    return Result;
}

std::vector<UdpConn> GetUdpConnections()
{
    std::vector<UdpConn> Result;
    DWORD BufLen = 0;
    GetExtendedUdpTable(nullptr, &BufLen, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);

    auto* Table = static_cast<MIB_UDPTABLE_OWNER_PID*>(std::malloc(BufLen));
    if (!Table) return Result;

    if (GetExtendedUdpTable(Table, &BufLen, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR)
    {
        for (DWORD I = 0; I < Table->dwNumEntries; I++)
        {
            const auto& Row = Table->table[I];
            UdpConn C = {};
            C.Proto     = Protocol::UdpV4;
            C.LocalAddr = Ipv4ToString(Row.dwLocalAddr);
            C.LocalPort = ntohs(static_cast<USHORT>(Row.dwLocalPort));
            C.Pid       = Row.dwOwningPid;
            Result.push_back(C);
        }
    }

    std::free(Table);
    return Result;
}

std::vector<UdpConn> GetUdpV6Connections()
{
    std::vector<UdpConn> Result;
    DWORD BufLen = 0;
    GetExtendedUdpTable(nullptr, &BufLen, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0);

    auto* Table = static_cast<MIB_UDP6TABLE_OWNER_PID*>(std::malloc(BufLen));
    if (!Table) return Result;

    if (GetExtendedUdpTable(Table, &BufLen, TRUE, AF_INET6, UDP_TABLE_OWNER_PID, 0) == NO_ERROR)
    {
        for (DWORD I = 0; I < Table->dwNumEntries; I++)
        {
            const auto& Row = Table->table[I];
            UdpConn C = {};
            C.Proto     = Protocol::UdpV6;
            C.LocalAddr = Ipv6ToString(Row.ucLocalAddr);
            C.LocalPort = ntohs(static_cast<USHORT>(Row.dwLocalPort));
            C.Pid       = Row.dwOwningPid;
            Result.push_back(C);
        }
    }

    std::free(Table);
    return Result;
}

std::wstring StateToString(ConnState State)
{
    switch (State)
    {
    case ConnState::Listen:      return L"LISTEN";
    case ConnState::Established: return L"ESTABLISHED";
    case ConnState::TimeWait:    return L"TIME_WAIT";
    case ConnState::CloseWait:   return L"CLOSE_WAIT";
    case ConnState::SynSent:     return L"SYN_SENT";
    case ConnState::SynRcvd:     return L"SYN_RCVD";
    case ConnState::FinWait1:    return L"FIN_WAIT_1";
    case ConnState::FinWait2:    return L"FIN_WAIT_2";
    case ConnState::Closing:     return L"CLOSING";
    case ConnState::LastAck:     return L"LAST_ACK";
    case ConnState::DeleteTcb:   return L"DELETE_TCB";
    default:                     return L"CLOSED";
    }
}

std::wstring ProtoToString(Protocol Proto)
{
    switch (Proto)
    {
    case Protocol::TcpV4: return L"TCP";
    case Protocol::TcpV6: return L"TCP6";
    case Protocol::UdpV4: return L"UDP";
    case Protocol::UdpV6: return L"UDP6";
    default:              return L"?";
    }
}

NetStats ComputeStats(const std::vector<NetConn>& TcpV4,
                      const std::vector<NetConn>& TcpV6,
                      const std::vector<UdpConn>& UdpV4,
                      const std::vector<UdpConn>& UdpV6)
{
    NetStats S = {};
    S.TotalTcpV4 = (DWORD)TcpV4.size();
    S.TotalTcpV6 = (DWORD)TcpV6.size();
    S.TotalUdpV4 = (DWORD)UdpV4.size();
    S.TotalUdpV6 = (DWORD)UdpV6.size();
    auto CountState = [&](const std::vector<NetConn>& V, ConnState Cs) {
        DWORD N = 0;
        for (const auto& C : V) if (C.State == Cs) N++;
        return N;
    };
    S.EstablishedCount = CountState(TcpV4, ConnState::Established)
                       + CountState(TcpV6, ConnState::Established);
    S.ListenCount      = CountState(TcpV4, ConnState::Listen)
                       + CountState(TcpV6, ConnState::Listen);
    S.TimeWaitCount    = CountState(TcpV4, ConnState::TimeWait)
                       + CountState(TcpV6, ConnState::TimeWait);
    return S;
}

static void PrintUsage()
{
    std::wcout
        << L"net probe - guest network connection viewer\n\n"
        << L"Usage: hv-probe.exe --netinfo [options]\n\n"
        << L"Options:\n"
        << L"  --tcp           Show TCP (v4) connections (default)\n"
        << L"  --tcp6          Show TCP v6 connections\n"
        << L"  --udp           Show UDP (v4) sockets\n"
        << L"  --udp6          Show UDP v6 sockets\n"
        << L"  --all           Show all protocols\n"
        << L"  --pid <n>       Show only connections for PID n\n"
        << L"  --state <name>  Filter by state (ESTABLISHED, LISTEN, etc.)\n"
        << L"  --process       Resolve PID to process name\n"
        << L"  --stats         Show summary statistics\n"
        << L"  --output <f>    Write results to file\n"
        << L"  --watch <sec>   Refresh every N seconds until Ctrl+C\n";
}

static void PrintTcpTable(const std::vector<NetConn>& Conns,
                          bool ShowProcess, HANDLE OutFile,
                          DWORD FilterPid = 0,
                          ConnState FilterState = ConnState::Unknown)
{
    const int W1 = 6, W2 = 42, W3 = 42, W4 = 14, W5 = 8;
    std::wstring Header = std::wstring(W1, L' ')
        + std::wstring(L"Proto") + std::wstring(W1, L' ')
        + L"Local Address" + std::wstring(W2 - 13, L' ')
        + L"Remote Address" + std::wstring(W3 - 14, L' ')
        + L"State" + std::wstring(W4 - 5, L' ')
        + L"PID";
    if (ShowProcess) Header += std::wstring(W5, L' ') + L"Process";
    Header += L"\n";
    std::wcout << Header;
    std::wcout << std::wstring(Header.size() + 10, L'-') << L"\n";

    for (const auto& C : Conns)
    {
        if (FilterPid && C.Pid != FilterPid) continue;
        if (FilterState != ConnState::Unknown && C.State != FilterState) continue;

        std::wstring Local  = C.LocalAddr  + L":" + std::to_wstring(C.LocalPort);
        std::wstring Remote = C.RemoteAddr + L":" + std::to_wstring(C.RemotePort);
        std::wstring Proto  = ProtoToString(C.Proto);
        std::wstring State  = StateToString(C.State);

        std::wostringstream Line;
        Line << std::left
             << std::setw(W1 + 5) << Proto
             << std::setw(W2)     << Local
             << std::setw(W3)     << Remote
             << std::setw(W4)     << State
             << C.Pid;
        if (ShowProcess)
            Line << L"  " << GetProcessName(C.Pid);
        Line << L"\n";

        std::wstring Str = Line.str();
        std::wcout << Str;
        if (OutFile != INVALID_HANDLE_VALUE)
        {
            std::string Mb(Str.begin(), Str.end());
            DWORD W = 0;
            WriteFile(OutFile, Mb.c_str(), (DWORD)Mb.size(), &W, nullptr);
        }
    }
}

static void PrintUdpTable(const std::vector<UdpConn>& Conns,
                          bool ShowProcess, HANDLE OutFile,
                          DWORD FilterPid = 0)
{
    std::wcout << std::left
               << std::setw(8)  << L"Proto"
               << std::setw(42) << L"Local Address"
               << L"PID\n"
               << std::wstring(60, L'-') << L"\n";

    for (const auto& C : Conns)
    {
        if (FilterPid && C.Pid != FilterPid) continue;
        std::wstring Local = C.LocalAddr + L":" + std::to_wstring(C.LocalPort);
        std::wostringstream Line;
        Line << std::left
             << std::setw(8)  << ProtoToString(C.Proto)
             << std::setw(42) << Local
             << C.Pid;
        if (ShowProcess) Line << L"  " << GetProcessName(C.Pid);
        Line << L"\n";
        std::wstring Str = Line.str();
        std::wcout << Str;
        if (OutFile != INVALID_HANDLE_VALUE)
        {
            std::string Mb(Str.begin(), Str.end());
            DWORD W = 0;
            WriteFile(OutFile, Mb.c_str(), (DWORD)Mb.size(), &W, nullptr);
        }
    }
}

int RunNetView(int Argc, wchar_t* Argv[])
{
    bool ShowTcp  = false, ShowTcp6 = false;
    bool ShowUdp  = false, ShowUdp6 = false;
    bool ShowProc = false, ShowStats = false;
    DWORD FilterPid = 0;
    ConnState FilterState = ConnState::Unknown;
    const wchar_t* OutFilePath = nullptr;
    DWORD WatchSec = 0;

    bool AnyProtoFlag = false;

    for (int I = 1; I < Argc; I++)
    {
        if      (wcscmp(Argv[I], L"--tcp")   == 0) { ShowTcp  = true; AnyProtoFlag = true; }
        else if (wcscmp(Argv[I], L"--tcp6")  == 0) { ShowTcp6 = true; AnyProtoFlag = true; }
        else if (wcscmp(Argv[I], L"--udp")   == 0) { ShowUdp  = true; AnyProtoFlag = true; }
        else if (wcscmp(Argv[I], L"--udp6")  == 0) { ShowUdp6 = true; AnyProtoFlag = true; }
        else if (wcscmp(Argv[I], L"--all")   == 0) { ShowTcp = ShowTcp6 = ShowUdp = ShowUdp6 = true; AnyProtoFlag = true; }
        else if (wcscmp(Argv[I], L"--process") == 0) ShowProc = true;
        else if (wcscmp(Argv[I], L"--stats")   == 0) ShowStats = true;
        else if (wcscmp(Argv[I], L"--pid")  == 0 && I + 1 < Argc) FilterPid  = (DWORD)_wtoi(Argv[++I]);
        else if (wcscmp(Argv[I], L"--watch")== 0 && I + 1 < Argc) WatchSec   = (DWORD)_wtoi(Argv[++I]);
        else if (wcscmp(Argv[I], L"--output")==0 && I + 1 < Argc) OutFilePath = Argv[++I];
        else if (wcscmp(Argv[I], L"--state")== 0 && I + 1 < Argc)
        {
            std::wstring S = Argv[++I];
            if      (S == L"ESTABLISHED") FilterState = ConnState::Established;
            else if (S == L"LISTEN")      FilterState = ConnState::Listen;
            else if (S == L"TIME_WAIT")   FilterState = ConnState::TimeWait;
            else if (S == L"CLOSE_WAIT")  FilterState = ConnState::CloseWait;
            else if (S == L"SYN_SENT")    FilterState = ConnState::SynSent;
        }
        else if (wcscmp(Argv[I], L"--help") == 0 || wcscmp(Argv[I], L"-h") == 0)
        {
            PrintUsage();
            return 0;
        }
    }

    if (!AnyProtoFlag) ShowTcp = true;

    WSADATA Wsa = {};
    WSAStartup(MAKEWORD(2, 2), &Wsa);

    HANDLE OutFile = INVALID_HANDLE_VALUE;
    if (OutFilePath)
    {
        OutFile = CreateFileW(OutFilePath, GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    }

    do
    {
        if (WatchSec)
        {
            CONSOLE_SCREEN_BUFFER_INFO Csbi = {};
            HANDLE Con = GetStdHandle(STD_OUTPUT_HANDLE);
            COORD Origin = { 0, 0 };
            DWORD Written = 0;
            GetConsoleScreenBufferInfo(Con, &Csbi);
            FillConsoleOutputCharacterW(Con, L' ',
                Csbi.dwSize.X * Csbi.dwSize.Y, Origin, &Written);
            SetConsoleCursorPosition(Con, Origin);
        }

        if (ShowTcp)
        {
            auto Conns = GetTcpConnections();
            std::wcout << L"\n[TCP]\n";
            PrintTcpTable(Conns, ShowProc, OutFile, FilterPid, FilterState);
        }
        if (ShowTcp6)
        {
            auto Conns = GetTcpV6Connections();
            std::wcout << L"\n[TCP6]\n";
            PrintTcpTable(Conns, ShowProc, OutFile, FilterPid, FilterState);
        }
        if (ShowUdp)
        {
            auto Conns = GetUdpConnections();
            std::wcout << L"\n[UDP]\n";
            PrintUdpTable(Conns, ShowProc, OutFile, FilterPid);
        }
        if (ShowUdp6)
        {
            auto Conns = GetUdpV6Connections();
            std::wcout << L"\n[UDP6]\n";
            PrintUdpTable(Conns, ShowProc, OutFile, FilterPid);
        }

        if (ShowStats)
        {
            auto TcpV4  = ShowTcp  ? GetTcpConnections()   : std::vector<NetConn>{};
            auto TcpV6c = ShowTcp6 ? GetTcpV6Connections() : std::vector<NetConn>{};
            auto UdpV4c = ShowUdp  ? GetUdpConnections()   : std::vector<UdpConn>{};
            auto UdpV6c = ShowUdp6 ? GetUdpV6Connections() : std::vector<UdpConn>{};
            NetStats S = ComputeStats(TcpV4, TcpV6c, UdpV4c, UdpV6c);
            std::wcout
                << L"\nStatistics:\n"
                << L"  TCP v4 total:    " << S.TotalTcpV4 << L"\n"
                << L"  TCP v6 total:    " << S.TotalTcpV6 << L"\n"
                << L"  UDP v4 total:    " << S.TotalUdpV4 << L"\n"
                << L"  UDP v6 total:    " << S.TotalUdpV6 << L"\n"
                << L"  Established:     " << S.EstablishedCount << L"\n"
                << L"  Listening:       " << S.ListenCount << L"\n"
                << L"  TIME_WAIT:       " << S.TimeWaitCount << L"\n";
        }

        if (WatchSec)
            Sleep(WatchSec * 1000);

    } while (WatchSec);

    if (OutFile != INVALID_HANDLE_VALUE)
        CloseHandle(OutFile);

    WSACleanup();
    return 0;
}
