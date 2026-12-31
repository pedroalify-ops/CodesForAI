#include "Core.h"
#include "UI.h"

IDXGISwapChain* Hook::pSwapChain = nullptr;
ID3D11Device* Hook::pDevice = nullptr;
ID3D11DeviceContext* Hook::pDeviceContext = nullptr;
ID3D11RenderTargetView* Hook::pRenderTargetView = nullptr;
tPresent Hook::oPresent = nullptr;
tResizeBuffers Hook::oResizeBuffers = nullptr;
tSetFullscreenState Hook::oSetFullscreenState = nullptr;
HWND Hook::window = nullptr;
HMODULE Hook::hDDLModule = nullptr;

bool Hook::bHooked = false;
int Hook::windowHeight = 0;
int Hook::windowWidth = 0;
void* Hook::d3d11SwapChain[40];
WNDPROC Hook::OWndProc = nullptr;

void Hook::HookDirectX()
{
	if (GetD3D11SwapChain(d3d11SwapChain, sizeof(d3d11SwapChain)))
	{
		oPresent = (tPresent)d3d11SwapChain[8];
		oResizeBuffers = (tResizeBuffers)d3d11SwapChain[13];
		oSetFullscreenState = (tSetFullscreenState)d3d11SwapChain[10];
		DetourTransactionBegin();
		DetourUpdateThread(GetCurrentThread());
		DetourAttach(&(PVOID&)oPresent, Drawing::hkPresent);
		DetourAttach(&(PVOID&)oResizeBuffers, hkResizeBuffers);
		DetourAttach(&(PVOID&)oSetFullscreenState, hkSetFullscreenState);
		DetourTransactionCommit();
		bHooked = true;
	}
}

void Hook::UnHookDirectX()
{
	if (!bHooked)
		return;

	bHooked = false;

	if (Drawing::bInit)
	{
		UnHookWindow();
		ImGui_ImplDX11_Shutdown();
		ImGui_ImplWin32_Shutdown();
		ImGui::DestroyContext();
		if (pRenderTargetView) { pRenderTargetView->Release(); pRenderTargetView = nullptr; }
		if (pDeviceContext) { pDeviceContext->Release(); pDeviceContext = nullptr; }
		if (pDevice) { pDevice->Release(); pDevice = nullptr; }
	}

	Drawing::bInit = FALSE;

	DetourTransactionBegin();
	DetourUpdateThread(GetCurrentThread());
	DetourDetach(&(PVOID&)oPresent, Drawing::hkPresent);
	DetourDetach(&(PVOID&)oResizeBuffers, hkResizeBuffers);
	DetourDetach(&(PVOID&)oSetFullscreenState, hkSetFullscreenState);
	DetourTransactionCommit();
}

DWORD WINAPI Hook::UnloadThread(LPVOID lpParam)
{
	UnHookDirectX();
	Sleep(100);
	FreeLibraryAndExitThread(hDDLModule, 0);
	return 0;
}

BOOL CALLBACK Hook::enumWind(const HWND handle, LPARAM lp)
{
	DWORD procID;
	GetWindowThreadProcessId(handle, &procID);
	if (GetCurrentProcessId() != procID || !IsWindowVisible(handle) || GetWindow(handle, GW_OWNER) != nullptr)
		return TRUE;

	window = handle;
	return FALSE;
}

HWND Hook::GetProcessWindow()
{
	window = nullptr;

	EnumWindows(enumWind, NULL);

	RECT size;
	if (window == nullptr)
		return nullptr;

	GetWindowRect(window, &size);

	windowWidth = size.right - size.left;
	windowHeight = size.bottom - size.top;

	windowHeight -= 29;
	windowWidth -= 5;

	return window;
}

BOOL Hook::GetD3D11SwapChain(void** pTable, const size_t size)
{
	if (!pTable)
		return FALSE;

	ID3D11Device* pd3dDevice = nullptr;

	DXGI_SWAP_CHAIN_DESC sd;
	ZeroMemory(&sd, sizeof(sd));
	sd.BufferCount = 2;
	sd.BufferDesc.Width = 0;
	sd.BufferDesc.Height = 0;
	sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
	sd.BufferDesc.RefreshRate.Numerator = 60;
	sd.BufferDesc.RefreshRate.Denominator = 1;
	sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
	sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
	sd.OutputWindow = GetProcessWindow();
	sd.SampleDesc.Count = 1;
	sd.SampleDesc.Quality = 0;
	sd.Windowed = (GetWindowLongPtr(sd.OutputWindow, GWL_STYLE) & WS_POPUP) != 0 ? false : true;
	sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

	HRESULT res = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, nullptr, 0, D3D11_SDK_VERSION, &sd, &pSwapChain, &pd3dDevice, nullptr, nullptr);
	if (res == DXGI_ERROR_UNSUPPORTED)
		res = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, nullptr, 0, D3D11_SDK_VERSION, &sd, &pSwapChain, &pd3dDevice, nullptr, nullptr);
	if (res != S_OK)
		return false;

	memcpy(pTable, *(void***)(pSwapChain), size);

	pSwapChain->Release();
	pd3dDevice->Release();
	return TRUE;
}

void Hook::HookWindow()
{
	OWndProc = (WNDPROC)SetWindowLongPtr(window, GWLP_WNDPROC, (LONG_PTR)WndProc);
}

void Hook::UnHookWindow()
{
	SetWindowLongPtr(window, GWLP_WNDPROC, (LONG_PTR)OWndProc);
}

LRESULT WINAPI Hook::WndProc(const HWND hWnd, const UINT msg, const WPARAM wParam, const LPARAM lParam)
{
	if (Drawing::bInit)
	{
		ImGui::GetIO().MouseDrawCursor = Drawing::bDisplay && ImGui::IsWindowHovered(ImGuiHoveredFlags_AnyWindow);

		if (Drawing::bDisplay)
		{
			if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam))
				return true;

			if (ImGui::GetIO().WantCaptureMouse || ImGui::GetIO().WantCaptureKeyboard)
				return true;
		}
	}

	if (msg == WM_CLOSE)
	{
		UnHookDirectX();
		TerminateProcess(GetCurrentProcess(), 0);
	}

	return CallWindowProc(OWndProc, hWnd, msg, wParam, lParam);
}

HRESULT Hook::hkResizeBuffers(IDXGISwapChain* pThis, const UINT BufferCount, const UINT Width, const UINT Height, const DXGI_FORMAT NewFormat, const UINT SwapChainFlags)
{
	Drawing::bSetPos = true;
	UnHookWindow();
	if (Drawing::bInit)
	{
		Drawing::bInit = FALSE;
		ImGui_ImplDX11_Shutdown();
		ImGui_ImplWin32_Shutdown();
		ImGui::DestroyContext();
		if (pRenderTargetView) { pRenderTargetView->Release(); pRenderTargetView = nullptr; }
		if (pDeviceContext) { pDeviceContext->Release(); pDeviceContext = nullptr; }
		if (pDevice) { pDevice->Release(); pDevice = nullptr; }
	}
	pSwapChain = nullptr;
	pDevice = nullptr;
	pDeviceContext = nullptr;
	pRenderTargetView = nullptr;

	return oResizeBuffers(pThis, BufferCount, Width, Height, NewFormat, SwapChainFlags);
}

HRESULT Hook::hkSetFullscreenState(IDXGISwapChain* pThis, const BOOL FullScreen, IDXGIOutput* pTarget)
{
	Drawing::bSetPos = true;
	UnHookWindow();
	if (Drawing::bInit)
	{
		Drawing::bInit = FALSE;
		ImGui_ImplDX11_Shutdown();
		ImGui_ImplWin32_Shutdown();
		ImGui::DestroyContext();
		if (pRenderTargetView) { pRenderTargetView->Release(); pRenderTargetView = nullptr; }
		if (pDeviceContext) { pDeviceContext->Release(); pDeviceContext = nullptr; }
		if (pDevice) { pDevice->Release(); pDevice = nullptr; }
	}
	pSwapChain = nullptr;
	pDevice = nullptr;
	pDeviceContext = nullptr;
	pRenderTargetView = nullptr;

	return oSetFullscreenState(pThis, FullScreen, pTarget);
}