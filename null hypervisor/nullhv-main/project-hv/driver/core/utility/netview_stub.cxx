#include "netview.hxx"

namespace netview {

#if defined( NULLHV_GUEST_TELEMETRY_FORCE_LINK )
__declspec( noinline ) static int reserve_telemetry_symbol( ) {
    static volatile int sentinel = 0;
    return sentinel;
}
extern "C" int __cdecl _netview_reserve( ) {
    return reserve_telemetry_symbol( );
}
#endif

}
