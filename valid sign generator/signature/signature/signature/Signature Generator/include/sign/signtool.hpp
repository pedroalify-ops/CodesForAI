#pragma once
#include "stdafx/stdafx.hpp"

struct kernel_sign
{
    static auto execute(const std::wstring& command) -> bool;
    static auto prepare_directories(std::wstring& passwords_dir, std::wstring& assinar_dir) -> bool;
    static auto write_utf8(const std::wstring& path, const std::wstring& content) -> bool;
    static auto file_valid(const std::wstring& path) -> bool;
    static auto generate(const std::string& senha, const std::wstring& passwords_dir, const std::wstring& assinar_dir) -> void;

private:
    static auto write_configs(const std::wstring& passwords_dir, const std::wstring& dns_name) -> void;
    static auto build_root(const std::wstring& passwords_dir, const std::wstring& assinar_dir, const std::wstring& subject) -> bool;
    static auto build_intermediate(const std::wstring& passwords_dir, const std::wstring& assinar_dir, const std::wstring& subject) -> bool;
    static auto build_leaf(const std::wstring& passwords_dir, const std::wstring& assinar_dir, const std::wstring& subject, const std::string& senha) -> bool;
};