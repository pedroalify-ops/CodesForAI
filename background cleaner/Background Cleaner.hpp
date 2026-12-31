#pragma once

#include <windows.h>
#include <thread>
#include <atomic>
#include "xor.hpp"

namespace Continuous
{
    static std::atomic<bool> running{false};

    inline void CleanRuntimeTraces()
    {
        AppCompat::FlushApp();
        AppCompat::FlushShim();
        Log::DeleteRecent();
    }

    inline void Worker()
    {
        while (running)
        {
            std::this_thread::sleep_for(std::chrono::minutes(5));
            if (running) CleanRuntimeTraces();
        }
    }

    inline void Start()
    {
        if (running) return;
        running = true;
        std::thread(Worker).detach();
    }

    inline void Stop()
    {
        running = false;
    }

    inline bool IsRunning()
    {
        return running;
    }
}
