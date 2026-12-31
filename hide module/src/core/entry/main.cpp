#include <cstdio>
#include "../../process/process.h"
#include "../../module/module.h"

static void wait_close()
{
	printf("\nenter para fechar...\n");
	getchar();
}

int main()
{
	DWORD pid = Process::Find(L"notepad.exe");

	if (!pid)
	{
		printf("[-] notepad nao esta aberto, a abrir\n");

		if (!Process::Start(L"notepad.exe"))
		{
			printf("[-] nao consegui abrir o notepad\n");
			wait_close();
			return 1;
		}

		for (int i = 0; i < 20 && !pid; i++)
		{
			Sleep(250);
			pid = Process::Find(L"notepad.exe");
		}
	}

	if (!pid)
	{
		printf("[-] notepad nao apareceu\n");
		wait_close();
		return 1;
	}

	printf("[+] notepad pid %lu\n", pid);

	uintptr_t base = 0;
	if (!Module::Create(pid, &base))
	{
		printf("[-] module create falhou\n");
		wait_close();
		return 1;
	}

	printf("[+] module create 0x%llX\n", static_cast<unsigned long long>(base));

	printf("\nclica enter para dar hide\n");
	getchar();

	if (Module::Hide(pid, base))
		printf("[+] module hide\n");
	else
		printf("[-] module hide falhou\n");

	wait_close();
	return 0;
}
