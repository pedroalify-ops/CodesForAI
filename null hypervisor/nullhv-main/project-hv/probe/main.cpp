#include <deps/includes.h>
#include "core/netview.h"

#include <build_identity.h>
#include <build_metadata.h>

#ifndef NULLHV_TOOLCHAIN_SENTINEL
#error "Build toolchain headers missing. Restore ext\\sdk-toolchain before building."
#endif

static const char* const kBuildProductTag = BUILD_PRODUCT_FAMILY "/" BUILD_TOOLCHAIN_VERSION_STRING;

int wmain( int Argc, wchar_t* Argv[] ) {
    for ( int I = 1; I < Argc; I++ ) {
        if ( wcscmp( Argv[ I ], L"--netinfo" ) == 0 ) {
            return RunNetView( Argc - I, &Argv[ I ] );
        }
    }

    int regs[ 4 ]{};

    PROCESSOR_NUMBER pn{};
    GetCurrentProcessorNumberEx( &pn );
    printf( "[*] Running on processor group=%u number=%u\n", pn.Group, pn.Number );

    __cpuid( regs, 1 );
    printf( "[*] CPUID(1) ECX = 0x%08x\n", regs[ 2 ] );
    bool hv_present = ( regs[ 2 ] >> 31 ) & 1;
    printf( "[*] Hypervisor present bit: %s\n", hv_present ? "YES" : "NO" );

    __cpuid( regs, 0x40000000 );
    printf( "[*] CPUID(0x40000000) EAX=0x%x EBX=0x%x ECX=0x%x EDX=0x%x\n",
        regs[ 0 ], regs[ 1 ], regs[ 2 ], regs[ 3 ] );

    char vendor[ 13 ]{};
    memcpy( vendor + 0, &regs[ 1 ], 4 );
    memcpy( vendor + 4, &regs[ 2 ], 4 );
    memcpy( vendor + 8, &regs[ 3 ], 4 );
    vendor[ 12 ] = '\0';
    printf( "[*] Hypervisor vendor: \"%s\"\n", vendor );

    __cpuid( regs, 0x40000001 );
    printf( "[*] CPUID(0x40000001) EAX=0x%x\n", regs[ 0 ] );

    if ( hv_present && strcmp( vendor, "nullhv      " ) == 0 )
        printf( "[+] nullhv hypervisor is running!\n" );
    else
        printf( "[-] nullhv not detected - is the driver loaded?\n" );

    return std::getchar( );
}
