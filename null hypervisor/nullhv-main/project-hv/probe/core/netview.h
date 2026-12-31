#pragma once
#include <Windows.h>
#include <string>
#include <vector>

enum class ConnState
{
    Closed, Listen, SynSent, SynRcvd, Established,
    FinWait1, FinWait2, CloseWait, Closing, LastAck, TimeWait, DeleteTcb, Unknown
};

enum class Protocol
{
    TcpV4, TcpV6, UdpV4, UdpV6
};

struct NetConn
{
    Protocol Proto;
    std::wstring LocalAddr;
    USHORT LocalPort;
    std::wstring RemoteAddr;
    USHORT RemotePort;
    ConnState State;
    DWORD Pid;
    std::wstring ProcessName;
};

struct UdpConn
{
    Protocol Proto;
    std::wstring LocalAddr;
    USHORT LocalPort;
    DWORD Pid;
    std::wstring ProcessName;
};

struct NetStats
{
    DWORD TotalTcpV4;
    DWORD TotalTcpV6;
    DWORD TotalUdpV4;
    DWORD TotalUdpV6;
    DWORD EstablishedCount;
    DWORD ListenCount;
    DWORD TimeWaitCount;
};

std::vector<NetConn> GetTcpConnections();
std::vector<NetConn> GetTcpV6Connections();
std::vector<UdpConn> GetUdpConnections();
std::vector<UdpConn> GetUdpV6Connections();
std::wstring StateToString(ConnState State);
std::wstring ProtoToString(Protocol Proto);
std::wstring GetProcessName(DWORD Pid);
NetStats ComputeStats(const std::vector<NetConn>& TcpV4,
                      const std::vector<NetConn>& TcpV6,
                      const std::vector<UdpConn>& UdpV4,
                      const std::vector<UdpConn>& UdpV6);

int RunNetView(int Argc, wchar_t* Argv[]);
