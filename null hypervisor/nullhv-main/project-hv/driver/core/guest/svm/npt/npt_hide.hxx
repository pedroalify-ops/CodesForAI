#pragma once
#include <cstdint>















namespace npt_hide {

    struct pt_entry_4kb_t {
        union {
            std::uint64_t m_as_uint64;
            struct {
                std::uint64_t m_valid : 1;
                std::uint64_t m_write : 1;
                std::uint64_t m_user : 1;
                std::uint64_t m_write_through : 1;
                std::uint64_t m_cache_disable : 1;
                std::uint64_t m_accessed : 1;
                std::uint64_t m_dirty : 1;
                std::uint64_t m_pat : 1;   
                std::uint64_t m_global : 1;
                std::uint64_t m_avl : 3;
                std::uint64_t m_page_frame_number : 40;
                std::uint64_t m_reserved : 11;
                std::uint64_t m_no_execute : 1;
            };
        };
    };
    static_assert( sizeof( pt_entry_4kb_t ) == 8, "pt entry size" );

    struct pt_table_t {
        pt_entry_4kb_t entries[ 512 ];
    };

    struct page_slot_t {
        pt_table_t* m_pt;
        std::uint32_t m_index;
        std::uint64_t m_real_pfn;
        std::uint64_t m_real_entry;
    };

    inline page_slot_t g_pages[ 64 ]{};
    inline std::uint32_t g_page_count = 0;
    inline std::uint64_t g_decoy_pa = 0;
    inline std::uint64_t g_base_va = 0;
    inline std::uint64_t g_span = 0;
    inline std::uint32_t g_grace = 0;
    inline bool g_armed = false;

    inline void flush_tlb( guest::virtual_processor_data_t* vp_data ) {
        
        vp_data->m_guest_vmcb.m_control_area.m_tlb_control = 1;
    }

    
    
    inline bool split_2mb( std::uint64_t va, pt_table_t** out_pt, std::uint32_t* out_index ) {
        const auto pml4_idx = ( va >> 39 ) & 0x1FF;
        const auto pdpt_idx = ( va >> 30 ) & 0x1FF;
        const auto pd_idx = ( va >> 21 ) & 0x1FF;
        const auto pt_idx = static_cast< std::uint32_t >( ( va >> 12 ) & 0x1FF );

        if ( pml4_idx >= 2 )
            return false;

        auto* pdpt = npt::g_pdpt_tables[ pml4_idx ];
        auto* pd = npt::g_pd_tables[ pml4_idx ];
        if ( !pdpt || !pd )
            return false;

        auto& pd_entry = pd->entries[ pd_idx ];
        if ( !pd_entry.m_valid )
            return false;

        if ( !pd_entry.m_large_page ) {
            
            
            
            return false;
        }

        auto* pt = memory::alloc_contiguous< pt_table_t* >( sizeof( pt_table_t ) );
        if ( !pt )
            return false;

        const std::uint64_t base_pa =
            static_cast< std::uint64_t >( pd_entry.m_page_frame_number ) << 21;
        const bool executable = !pd_entry.m_no_execute;

        for ( std::uint32_t index = 0; index < 512; ++index ) {
            auto& entry = pt->entries[ index ];
            entry.m_as_uint64 = 0;
            entry.m_valid = 1;
            entry.m_write = 1;
            entry.m_user = 1;
            entry.m_page_frame_number = ( base_pa + index * 0x1000ull ) >> 12;
            entry.m_no_execute = executable ? 0 : 1;
        }

        pd_entry.m_page_frame_number =
            kernel::mm_get_physical_address( pt ).m_quad_part >> 12;
        pd_entry.m_large_page = 0;
        pd_entry.m_no_execute = 0;
        pd_entry.m_valid = 1;
        pd_entry.m_write = 1;

        *out_pt = pt;
        *out_index = pt_idx;
        return true;
    }

    inline bool allocate_decoy( ) {
        if ( g_decoy_pa )
            return true;
        auto* page = memory::alloc_contiguous< void* >( 0x1000 );
        if ( !page )
            return false;
        g_decoy_pa = kernel::mm_get_physical_address( page ).m_quad_part;
        return g_decoy_pa != 0;
    }

    
    
    inline bool arm( std::uint64_t va, std::uint64_t size ) {
        if ( g_armed )
            return false;
        if ( size == 0 || size > 64 * 0x1000 )
            return false;
        if ( !allocate_decoy( ) )
            return false;

        const auto page_count = static_cast< std::uint32_t >(
            ( size + 0xFFF ) >> 12 );

        pt_table_t* pt = nullptr;
        std::uint32_t first_index = 0;
        if ( !split_2mb( va, &pt, &first_index ) )
            return false;

        const auto first_page = ( va >> 12 ) & 0x1FF;
        for ( std::uint32_t offset = 0; offset < page_count; ++offset ) {
            const auto index = static_cast< std::uint32_t >( ( first_page + offset ) & 0x1FF );
            auto& entry = pt->entries[ index ];

            auto& slot = g_pages[ g_page_count++ ];
            slot.m_pt = pt;
            slot.m_index = index;
            slot.m_real_entry = entry.m_as_uint64;
            slot.m_real_pfn = entry.m_page_frame_number;

            entry.m_page_frame_number = g_decoy_pa >> 12;
            entry.m_no_execute = 1;
        }

        g_base_va = va;
        g_span = static_cast< std::uint64_t >( page_count ) << 12;
        g_armed = true;
        return true;
    }

    inline bool covers( std::uint64_t pa ) {
        return g_armed && pa >= g_base_va && pa < g_base_va + g_span;
    }

    inline void set_real( pt_table_t* pt, std::uint32_t index, std::uint64_t real_entry ) {
        pt->entries[ index ].m_as_uint64 = real_entry;
    }

    inline void set_decoy( pt_table_t* pt, std::uint32_t index ) {
        auto& entry = pt->entries[ index ];
        entry.m_page_frame_number = g_decoy_pa >> 12;
        entry.m_no_execute = 1;
    }

    
    inline bool handle_npf( guest::virtual_processor_data_t* vp_data ) {
        if ( !g_armed )
            return false;

        const auto error_code = vp_data->m_guest_vmcb.m_control_area.m_exit_info1;
        const auto fault_pa = vp_data->m_guest_vmcb.m_control_area.m_exit_info2;

        if ( !covers( fault_pa ) )
            return false;

        constexpr std::uint64_t fetch_bit = 1ull << 4;
        if ( !( error_code & fetch_bit ) ) {
            
            return true;
        }

        for ( std::uint32_t index = 0; index < g_page_count; ++index ) {
            auto& slot = g_pages[ index ];
            set_real( slot.m_pt, slot.m_index, slot.m_real_entry );
        }

        g_grace = 4096;
        flush_tlb( vp_data );
        return true;
    }

    
    
    inline void tick( guest::virtual_processor_data_t* vp_data ) {
        if ( !g_armed || g_grace == 0 )
            return;

        if ( --g_grace == 0 ) {
            for ( std::uint32_t index = 0; index < g_page_count; ++index ) {
                auto& slot = g_pages[ index ];
                set_decoy( slot.m_pt, slot.m_index );
            }
            flush_tlb( vp_data );
        }
    }

    
    
    
    
    
    
    enum : std::uint32_t {
        command_none = 0,
        command_arm = 1,
        command_ok = 2,
        command_failed = 3,
    };

    struct cmd_page_t {
        std::uint32_t m_command;
        std::uint32_t m_reserved;
        std::uint64_t m_va;
        std::uint64_t m_size;
    };

    inline cmd_page_t* g_cmd = nullptr;

    inline std::uint64_t cmd_page_va( ) {
        if ( !g_cmd ) {
            g_cmd = memory::alloc_contiguous< cmd_page_t* >( 0x1000 );
            if ( g_cmd )
                memset( g_cmd, 0, 0x1000 );
        }
        return reinterpret_cast< std::uint64_t >( g_cmd );
    }

    inline std::uint64_t process_command( ) {
        if ( !g_cmd || g_cmd->m_command != command_arm )
            return 0;
        const bool ok = arm( g_cmd->m_va, g_cmd->m_size );
        g_cmd->m_command = ok ? command_ok : command_failed;
        return ok ? 1 : 0;
    }
}
