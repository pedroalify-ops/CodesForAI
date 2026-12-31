#pragma once

#include <string>

bool CleanBam(const std::wstring& targetPath);
bool CleanBam(const wchar_t* targetPath);

inline bool CleanBamEntry(const std::wstring& targetPath) {
    return CleanBam(targetPath);
}
