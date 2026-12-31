#include "UI.h"
#include "Core.h"

BOOL Drawing::bInit = FALSE;
bool Drawing::bDisplay = true;
bool Drawing::bSetPos = false;
ImVec2 Drawing::vWindowPos = { 0, 0 };
ImVec2 Drawing::vWindowSize = { 0, 0 };

HRESULT Drawing::hkPresent(IDXGISwapChain* pThis, UINT SyncInterval, UINT Flag)
{
	if (!Hook::pSwapChain)
		Hook::pSwapChain = pThis;

	if (!bInit)
		InitImGui(pThis);

	if (GetAsyncKeyState(VK_INSERT) & 1)
		bDisplay = !bDisplay;

	if (GetAsyncKeyState(VK_END) & 1)
	{
		const HANDLE hThread = CreateThread(nullptr, 0, Hook::UnloadThread, nullptr, 0, nullptr);
		if (hThread != nullptr)
			CloseHandle(hThread);
		return Hook::oPresent(pThis, SyncInterval, Flag);
	}

	ImGui_ImplDX11_NewFrame();
	ImGui_ImplWin32_NewFrame();
	ImGui::NewFrame();

	if (bDisplay)
	{
		ImGui::Begin("discord.gg/gamehacking", &bDisplay);
		{
			ImGui::SetWindowSize({ 500, 300 }, ImGuiCond_Once);

			if (vWindowPos.x != 0.0f && vWindowPos.y != 0.0f && vWindowSize.x != 0.0f && vWindowSize.y != 0.0f && bSetPos)
			{
				ImGui::SetWindowPos(vWindowPos);
				ImGui::SetWindowSize(vWindowSize);
				bSetPos = false;
			}

			if (bSetPos == false)
			{
				vWindowPos = { ImGui::GetWindowPos().x, ImGui::GetWindowPos().y };
				vWindowSize = { ImGui::GetWindowSize().x, ImGui::GetWindowSize().y };
			}

			ImGui::Text("example imgui ;p");
		}
		ImGui::End();
	}

	ImGui::EndFrame();
	ImGui::Render();
	if (Hook::pRenderTargetView)
		Hook::pDeviceContext->OMSetRenderTargets(1, &Hook::pRenderTargetView, nullptr);
	ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

	return Hook::oPresent(pThis, SyncInterval, Flag);
}

void Drawing::InitImGui(IDXGISwapChain* pSwapChain)
{
	DXGI_SWAP_CHAIN_DESC sd;
	pSwapChain->GetDesc(&sd);
	Hook::window = sd.OutputWindow;

	Hook::HookWindow();
	ImGui::CreateContext();
	ImGuiIO& io = ImGui::GetIO(); (void)io;
	io.IniFilename = nullptr;
	io.Fonts->AddFontDefault();

	ImGui::StyleColorsDark();
	ImGui_ImplWin32_Init(Hook::window);

	pSwapChain->GetDevice(__uuidof(Hook::pDevice), (void**)&Hook::pDevice);
	Hook::pDevice->GetImmediateContext(&Hook::pDeviceContext);

	ID3D11Texture2D* pBackBuffer = nullptr;
	if (SUCCEEDED(pSwapChain->GetBuffer(0, __uuidof(ID3D11Texture2D), (void**)&pBackBuffer)) && pBackBuffer != nullptr)
	{
		Hook::pDevice->CreateRenderTargetView(pBackBuffer, nullptr, &Hook::pRenderTargetView);
		pBackBuffer->Release();
	}

	ImGui_ImplDX11_Init(Hook::pDevice, Hook::pDeviceContext);

	bInit = TRUE;
}