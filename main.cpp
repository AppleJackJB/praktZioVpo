#include <windows.h>
#include <shellapi.h>

#include "resource.h"

#pragma comment(lib, "shell32.lib")

namespace {

constexpr UINT WM_TRAYICON = WM_APP + 1;
constexpr UINT UID_TRAYICON = 1;
constexpr wchar_t kMutexName[] = L"Local\\TrayWin32ZSO_SingleInstance";

HWND g_hwnd = nullptr;
UINT g_wmTaskbarCreated = 0;
HANDLE g_hMutex = nullptr;
bool g_startHidden = false;

NOTIFYICONDATAW g_nid{};

bool ParseCommandLine(int showCmd) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) {
        return showCmd == SW_HIDE;
    }
    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"/background") == 0 || _wcsicmp(argv[i], L"-background") == 0) {
            LocalFree(argv);
            return true;
        }
    }
    LocalFree(argv);
    return showCmd == SW_HIDE;
}

void InitNotifyIconData(HWND hwnd) {
    ZeroMemory(&g_nid, sizeof(g_nid));
    g_nid.cbSize = sizeof(NOTIFYICONDATAW);
    g_nid.hWnd = hwnd;
    g_nid.uID = UID_TRAYICON;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    g_nid.uCallbackMessage = WM_TRAYICON;
    g_nid.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wcscpy_s(g_nid.szTip, _countof(g_nid.szTip), L"TrayWin32 ZSO");
}

bool AddTrayIcon() {
    return Shell_NotifyIconW(NIM_ADD, &g_nid) == TRUE;
}

void RemoveTrayIcon() {
    Shell_NotifyIconW(NIM_DELETE, &g_nid);
}

void ShowMainWindow() {
    if (!g_hwnd) {
        return;
    }
    ShowWindow(g_hwnd, SW_SHOW);
    ShowWindow(g_hwnd, SW_RESTORE);
    SetForegroundWindow(g_hwnd);
}

void RequestExit() {
    RemoveTrayIcon();
    if (g_hwnd) {
        DestroyWindow(g_hwnd);
    } else {
        PostQuitMessage(0);
    }
}

void ShowTrayContextMenu(HWND hwnd) {
    HMENU hMenu = CreatePopupMenu();
    if (!hMenu) {
        return;
    }
    AppendMenuW(hMenu, MF_STRING, ID_TRAY_OPEN, L"Открыть");
    AppendMenuW(hMenu, MF_STRING, ID_TRAY_EXIT, L"Выход");

    POINT pt{};
    GetCursorPos(&pt);

    SetForegroundWindow(hwnd);
    TrackPopupMenu(hMenu, TPM_RIGHTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd,
                   nullptr);
    DestroyMenu(hMenu);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE:
        InitNotifyIconData(hwnd);
        if (!AddTrayIcon()) {
            MessageBoxW(hwnd, L"Не удалось добавить иконку в область уведомлений.", L"Ошибка",
                        MB_ICONERROR);
        }
        return 0;

    case WM_TRAYICON:
        if (lParam == WM_LBUTTONUP) {
            ShowMainWindow();
        } else if (lParam == WM_RBUTTONUP) {
            ShowTrayContextMenu(hwnd);
        }
        return 0;

    case WM_COMMAND: {
        const int id = LOWORD(wParam);
        if (id == IDM_FILE_EXIT || id == ID_TRAY_EXIT) {
            RequestExit();
        } else if (id == ID_TRAY_OPEN) {
            ShowMainWindow();
        }
        return 0;
    }

    case WM_CLOSE:
        ShowWindow(hwnd, SW_HIDE);
        return 0;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;

    default:
        if (msg == g_wmTaskbarCreated) {
            Shell_NotifyIconW(NIM_DELETE, &g_nid);
            InitNotifyIconData(hwnd);
            AddTrayIcon();
        }
        break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

}

int APIENTRY wWinMain(_In_ HINSTANCE hInstance, _In_opt_ HINSTANCE, _In_ LPWSTR, _In_ int nCmdShow) {
    g_hMutex = CreateMutexW(nullptr, TRUE, kMutexName);
    if (!g_hMutex) {
        return 0;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(g_hMutex);
        g_hMutex = nullptr;
        return 0;
    }

    g_startHidden = ParseCommandLine(nCmdShow);
    g_wmTaskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");

    WNDCLASSW wc{};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = L"TrayWin32ZSO_MainClass";
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszMenuName = MAKEINTRESOURCEW(IDR_MAINMENU);

    if (!RegisterClassW(&wc)) {
        CloseHandle(g_hMutex);
        g_hMutex = nullptr;
        return 0;
    }

    g_hwnd = CreateWindowExW(0, wc.lpszClassName, L"TrayWin32 — ZSO практика", WS_OVERLAPPEDWINDOW,
                             CW_USEDEFAULT, CW_USEDEFAULT, 480, 320, nullptr, nullptr, hInstance,
                             nullptr);
    if (!g_hwnd) {
        CloseHandle(g_hMutex);
        g_hMutex = nullptr;
        return 0;
    }

    if (!g_startHidden) {
        ShowWindow(g_hwnd, nCmdShow == SW_HIDE ? SW_SHOW : nCmdShow);
        UpdateWindow(g_hwnd);
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    RemoveTrayIcon();
    if (g_hMutex) {
        CloseHandle(g_hMutex);
        g_hMutex = nullptr;
    }
    return static_cast<int>(msg.wParam);
}
