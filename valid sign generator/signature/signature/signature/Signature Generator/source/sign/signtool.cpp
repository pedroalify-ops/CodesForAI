#include "sign/signtool.hpp"

auto kernel_sign::execute(const std::wstring& command) -> bool
{
    return _wsystem(command.c_str()) == 0;
}

auto kernel_sign::prepare_directories(std::wstring& passwords_dir, std::wstring& assinar_dir) -> bool
{
    wchar_t desktop[MAX_PATH];
    if (!SHGetSpecialFolderPathW(NULL, desktop, CSIDL_DESKTOP, FALSE))
        return false;

    const std::wstring base = std::wstring(desktop) + xor (L"\\Certificados");
    passwords_dir = base + xor (L"\\Passwords");
    assinar_dir = base + xor (L"\\Assinar");

    const auto try_create = [](const std::wstring& p) -> bool {
        return CreateDirectoryW(p.c_str(), NULL) || GetLastError() == ERROR_ALREADY_EXISTS;
        };

    return try_create(base) && try_create(passwords_dir) && try_create(assinar_dir);
}

auto kernel_sign::write_utf8(const std::wstring& path, const std::wstring& content) -> bool
{
    std::wstring_convert<std::codecvt_utf8<wchar_t>> conv;
    std::ofstream file(conv.to_bytes(path), std::ios::out | std::ios::trunc | std::ios::binary);
    if (!file.is_open())
        return false;

    const auto bytes = conv.to_bytes(content);
    file.write(bytes.data(), static_cast<std::streamsize>(static_cast<long long>(bytes.size())));
    return file.good();
}

auto kernel_sign::file_valid(const std::wstring& path) -> bool
{
    WIN32_FILE_ATTRIBUTE_DATA data;
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data))
        return false;

    ULARGE_INTEGER size;
    size.LowPart = data.nFileSizeLow;
    size.HighPart = data.nFileSizeHigh;
    return size.QuadPart > 0;
}

auto kernel_sign::write_configs(const std::wstring& passwords_dir, const std::wstring& dns_name) -> void
{
    write_utf8(passwords_dir + xor (L"\\root_ext.cnf"), xor (L"[ v3_ca ]\nbasicConstraints = critical, CA:true\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always,issuer\nsubjectAltName = DNS:") + dns_name + L"\n");
    write_utf8(passwords_dir + xor (L"\\intermediate_ext.cnf"), xor (L"[ v3_intermediate_ca ]\nbasicConstraints = critical, CA:true, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always,issuer\nsubjectAltName = DNS:") + dns_name + L"\n");
    write_utf8(passwords_dir + xor (L"\\end_ext.cnf"), xor (L"[ v3_end ]\nbasicConstraints = CA:false\nkeyUsage = digitalSignature, nonRepudiation, keyEncipherment\nextendedKeyUsage = codeSigning\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid,issuer\nsubjectAltName = DNS:") + dns_name + L"\n");
}

auto kernel_sign::build_root(const std::wstring& passwords_dir, const std::wstring& assinar_dir, const std::wstring& subject) -> bool
{
    execute(xor (L"openssl genrsa -out \"") + passwords_dir + xor (L"\\root.key\" 4096"));
    execute(xor (L"openssl req -new -key \"") + passwords_dir + xor (L"\\root.key\" -out \"") + passwords_dir + xor (L"\\root.csr\" -subj \"") + subject + xor (L"\""));
    execute(xor (L"openssl x509 -req -in \"") + passwords_dir + xor (L"\\root.csr\" -signkey \"") + passwords_dir + xor (L"\\root.key\" -out \"") + assinar_dir + xor (L"\\root.crt\" -days 3650 -sha384 -extfile \"") + passwords_dir + xor (L"\\root_ext.cnf\" -extensions v3_ca"));

    return file_valid(assinar_dir + xor (L"\\root.crt"));
}

auto kernel_sign::build_intermediate(const std::wstring& passwords_dir, const std::wstring& assinar_dir, const std::wstring& subject) -> bool
{
    execute(xor (L"openssl genrsa -out \"") + passwords_dir + xor (L"\\intermediate.key\" 4096"));
    execute(xor (L"openssl req -new -key \"") + passwords_dir + xor (L"\\intermediate.key\" -out \"") + passwords_dir + xor (L"\\intermediate.csr\" -subj \"") + subject + xor (L"\""));
    execute(xor (L"openssl x509 -req -in \"") + passwords_dir + xor (L"\\intermediate.csr\" -CA \"") + assinar_dir + xor (L"\\root.crt\" -CAkey \"") + passwords_dir + xor (L"\\root.key\" -CAcreateserial -out \"") + assinar_dir + xor (L"\\intermediate.crt\" -days 1825 -sha384 -extfile \"") + passwords_dir + xor (L"\\intermediate_ext.cnf\" -extensions v3_intermediate_ca"));

    return file_valid(assinar_dir + xor (L"\\intermediate.crt"));
}

auto kernel_sign::build_leaf(const std::wstring& passwords_dir, const std::wstring& assinar_dir, const std::wstring& subject, const std::string& senha) -> bool
{
    execute(xor (L"openssl genrsa -out \"") + passwords_dir + xor (L"\\microsoft_windows.key\" 4096"));
    execute(xor (L"openssl req -new -key \"") + passwords_dir + xor (L"\\microsoft_windows.key\" -out \"") + passwords_dir + xor (L"\\microsoft_windows.csr\" -subj \"") + subject + xor (L"\""));
    execute(xor (L"openssl x509 -req -in \"") + passwords_dir + xor (L"\\microsoft_windows.csr\" -CA \"") + assinar_dir + xor (L"\\intermediate.crt\" -CAkey \"") + passwords_dir + xor (L"\\intermediate.key\" -CAcreateserial -out \"") + assinar_dir + xor (L"\\microsoft_windows.crt\" -days 1095 -sha384 -extfile \"") + passwords_dir + xor (L"\\end_ext.cnf\" -extensions v3_end"));

    if (!file_valid(assinar_dir + xor (L"\\microsoft_windows.crt")))
        return false;

    execute(xor (L"copy /b \"") + assinar_dir + xor (L"\\intermediate.crt\"+\"") + assinar_dir + xor (L"\\root.crt\" \"") + assinar_dir + xor (L"\\chain.crt\""));
    execute(xor (L"openssl pkcs12 -export -in \"") + assinar_dir + xor (L"\\microsoft_windows.crt\" -inkey \"") + passwords_dir + xor (L"\\microsoft_windows.key\" -certfile \"") + assinar_dir + xor (L"\\chain.crt\" -out \"") + assinar_dir + xor (L"\\microsoft_windows.pfx\" -password pass:") + std::wstring(senha.begin(), senha.end()));

    return true;
}

auto kernel_sign::generate(const std::string& senha, const std::wstring& passwords_dir, const std::wstring& assinar_dir) -> void
{
    const std::wstring dns_name = xor (L"update.microsoft.com");
    const std::wstring root_subject = xor (L"/C=US/O=Microsoft Corporation/L=Redmond/ST=Washington/CN=Windows Diagnostic Component CA/emailAddress=wdca@update.microsoft.com");
    const std::wstring inter_subject = xor (L"/C=US/O=Microsoft Corporation/L=Redmond/ST=Washington/CN=Windows Driver Verification Authority/emailAddress=wdva@update.microsoft.com");
    const std::wstring leaf_subject = xor (L"/C=US/O=Microsoft Corporation/L=Redmond/ST=Washington/CN=Windows Boot Configuration Publisher/emailAddress=wbcp@update.microsoft.com");

    write_configs(passwords_dir, dns_name);

    if (!build_root(passwords_dir, assinar_dir, root_subject))         return;
    if (!build_intermediate(passwords_dir, assinar_dir, inter_subject)) return;
    build_leaf(passwords_dir, assinar_dir, leaf_subject, senha);
}