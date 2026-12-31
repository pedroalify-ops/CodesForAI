#pragma once

typedef union _virt_addr_t {
    std::uintptr_t value;
    struct {
        std::uint64_t offset : 12;        
        std::uint64_t pte_index : 9;      
        std::uint64_t pde_index : 9;      
        std::uint64_t pdpte_index : 9;    
        std::uint64_t pml4e_index : 9;    
        std::uint64_t reserved : 16;      
    };
    struct {
        std::uint64_t offset_4kb : 12;    
        std::uint64_t pt_offset : 9;
        std::uint64_t pd_offset : 9;
        std::uint64_t pdpt_offset : 9;
        std::uint64_t pml4_offset : 9;
        std::uint64_t reserved2 : 16;
    };
    struct {
        std::uint64_t offset_2mb : 21;    
        std::uint64_t pd_offset2 : 9;
        std::uint64_t pdpt_offset2 : 9;
        std::uint64_t pml4_offset2 : 9;
        std::uint64_t reserved3 : 16;
    };
    struct {
        std::uint64_t offset_1gb : 30;    
        std::uint64_t pdpt_offset3 : 9;
        std::uint64_t pml4_offset3 : 9;
        std::uint64_t reserved4 : 16;
    };
} virt_addr_t, * pvirt_addr_t;

typedef union _pml4e {
    std::uint64_t value;
    struct {
        std::uint64_t present : 1;                   
        std::uint64_t read_write : 1;               
        std::uint64_t user_supervisor : 1;           
        std::uint64_t page_write_through : 1;        
        std::uint64_t cached_disable : 1;            
        std::uint64_t accessed : 1;                  
        std::uint64_t ignored0 : 1;                  
        std::uint64_t large_page : 1;               
        std::uint64_t ignored1 : 4;                 
        std::uint64_t pfn : 36;                     
        std::uint64_t reserved : 4;                 
        std::uint64_t ignored2 : 11;                
        std::uint64_t no_execute : 1;               
    } hard;
} pml4e, * ppml4e;

typedef union _pdpte {
    std::uint64_t value;
    struct {
        std::uint64_t present : 1;                   
        std::uint64_t read_write : 1;               
        std::uint64_t user_supervisor : 1;           
        std::uint64_t page_write_through : 1;        
        std::uint64_t cached_disable : 1;            
        std::uint64_t accessed : 1;                  
        std::uint64_t dirty : 1;                    
        std::uint64_t page_size : 1;                
        std::uint64_t ignored1 : 4;                 
        std::uint64_t pfn : 36;                     
        std::uint64_t reserved : 4;                 
        std::uint64_t ignored2 : 11;                
        std::uint64_t no_execute : 1;               
    } hard;
} pdpte, * ppdpte;

typedef union _pde {
    std::uint64_t value;
    struct {
        std::uint64_t present : 1;                   
        std::uint64_t read_write : 1;               
        std::uint64_t user_supervisor : 1;           
        std::uint64_t page_write_through : 1;        
        std::uint64_t cached_disable : 1;            
        std::uint64_t accessed : 1;                  
        std::uint64_t dirty : 1;                    
        std::uint64_t page_size : 1;                
        std::uint64_t global : 1;                   
        std::uint64_t ignored1 : 3;                 
        std::uint64_t pfn : 36;                     
        std::uint64_t reserved : 4;                 
        std::uint64_t ignored2 : 11;                
        std::uint64_t no_execute : 1;               
    } hard;
} pde, * ppde;

typedef union _pte {
    std::uint64_t value;
    struct {
        std::uint64_t present : 1;                   
        std::uint64_t read_write : 1;               
        std::uint64_t user_supervisor : 1;           
        std::uint64_t page_write_through : 1;        
        std::uint64_t cached_disable : 1;            
        std::uint64_t accessed : 1;                  
        std::uint64_t dirty : 1;                    
        std::uint64_t pat : 1;                      
        std::uint64_t global : 1;                   
        std::uint64_t ignored1 : 3;                 
        std::uint64_t pfn : 36;                     
        std::uint64_t reserved : 4;                 
        std::uint64_t ignored2 : 7;                 
        std::uint64_t protection_key : 4;           
        std::uint64_t no_execute : 1;               
    } hard;
} pte, * ppte;

struct physical_address_t {
    union {
        struct {
            std::uint32_t m_low_part;      
            std::int32_t m_high_part;      
        };
        struct {
            std::uint64_t m_quad_part;     
        };
    };
}; 

struct physical_memory_range_t {
    ularge_integer_t m_base_page;
    ularge_integer_t m_page_count;
}; 

struct processor_number_t {
    std::uint16_t m_group;
    std::uint8_t  m_number;
    std::uint8_t  m_reserved;
};

typedef union segment_selector_t {
    std::uint16_t value;

    struct {
        std::uint16_t rpl : 2;
        std::uint16_t ti : 1;
        std::uint16_t index : 13;
    };
};

#pragma pack(push, 1)
struct descriptor_table_register_t {
    std::uint16_t m_limit;
    std::uint64_t m_base;
};
static_assert( sizeof( descriptor_table_register_t ) == 10 );
#pragma pack(pop)

typedef descriptor_table_register_t gdtr_t;
typedef descriptor_table_register_t idtr_t;

struct segment_descriptor_t {
    std::uint16_t m_limit_low;
    std::uint16_t m_base_low;
    union {
        struct {
            std::uint32_t m_base_middle : 8;
            std::uint32_t m_type : 4;
            std::uint32_t m_system : 1;
            std::uint32_t m_dpl : 2;
            std::uint32_t m_present : 1;
            std::uint32_t m_limit_high : 4;
            std::uint32_t m_avl : 1;
            std::uint32_t m_long_mode : 1;
            std::uint32_t m_default_bit : 1;
            std::uint32_t m_granularity : 1;
            std::uint32_t m_base_high : 8;
        };
        std::uint32_t m_as_uint32;
    };
};
static_assert( sizeof( segment_descriptor_t ) == 8 );

struct segment_attribute_t {
    union {
        std::uint16_t m_as_uint16;
        struct {
            std::uint16_t m_type : 4;
            std::uint16_t m_system : 1;
            std::uint16_t m_dpl : 2;
            std::uint16_t m_present : 1;
            std::uint16_t m_avl : 1;
            std::uint16_t m_long_mode : 1;
            std::uint16_t m_default_bit : 1;
            std::uint16_t m_granularity : 1;
            std::uint16_t m_reserved1 : 4;
        };
    };
};
static_assert( sizeof( segment_attribute_t ) == 2 );

struct object_attributes_t {
    std::uint32_t m_length;
    void* m_root_directory;
    unicode_string_t* m_object_name;
    std::uint32_t m_attributes;
    void* m_security_descriptor;
    void* m_security_q1uality_of_service;
};