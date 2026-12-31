#pragma once

namespace netview {

enum class conn_state : unsigned char {
    closed       = 0,
    listen       = 1,
    syn_sent     = 2,
    syn_rcvd     = 3,
    established  = 4,
    fin_wait1    = 5,
    fin_wait2    = 6,
    close_wait   = 7,
    closing      = 8,
    last_ack     = 9,
    time_wait    = 10,
    delete_tcb   = 11,
    unknown      = 12,
};

enum class protocol : unsigned char {
    tcp_v4 = 0,
    tcp_v6 = 1,
    udp_v4 = 2,
    udp_v6 = 3,
};

struct guest_endpoint {
    unsigned __int32 addr_v4;
    unsigned __int8  addr_v6[ 16 ];
    unsigned __int16 port;
};

struct guest_conn_record {
    protocol        proto;
    conn_state      state;
    guest_endpoint  local;
    guest_endpoint  remote;
    unsigned __int32 owning_pid;
};

struct guest_telemetry_window {
    unsigned __int64 cycle_start;
    unsigned __int64 cycle_end;
    unsigned __int32 record_count;
    unsigned __int32 dropped;
};

#if defined( NULLHV_GUEST_TELEMETRY )
inline bool emit_record( const guest_conn_record*   ) { return false; }
inline bool window_open( guest_telemetry_window*   )  { return false; }
inline bool window_close( guest_telemetry_window*   ) { return false; }
#endif

}
