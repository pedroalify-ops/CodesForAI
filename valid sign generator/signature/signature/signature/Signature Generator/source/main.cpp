#include "stdafx/stdafx.hpp"
#include "sign/signtool.hpp"

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int)
{
    const std::string senha = xor ("1");
    std::wstring passwords_dir, assinar_dir;

    if (!kernel_sign::prepare_directories(passwords_dir, assinar_dir))
        return -1;

    SetCurrentDirectoryW(passwords_dir.c_str());
    kernel_sign::generate(senha, passwords_dir, assinar_dir);
    return 0;
}