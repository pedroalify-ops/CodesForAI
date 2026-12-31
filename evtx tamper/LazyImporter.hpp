#pragma once

#include <windows.h>

namespace li {
    template<typename T>
    class Cached {
    public:
        operator T() const { return nullptr; }
    };
}

#define LI_FN(func)       func
#define LI_FIND(lib,func) li::func
