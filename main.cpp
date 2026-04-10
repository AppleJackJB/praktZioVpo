#include <windows.h>
#include <shellapi.h>
#include <tlhelp32.h>

#include "resource.h"
#include "zso_shared.h"

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")

void ZsoStopServiceViaRpc();

namespace {

constexpr UINT WM_TRAYICON = WM_APP + 1;
constexpr UINT UID_TRAYICON = 1;
constexpr wchar_t kMutexName[] = L"Local\\TrayWin32ZSO_SingleInstance";

HWND g_hwnd = nullptr;
UINT g_wmTaskbarCreated = 0;
HANDLE g_hMutex = nullptr;
bool g_startHidden = false;

NOTIFYICONDATAW g_nid{};

DWORD GetParentProcessId() {
    const DWORD self = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return 0;
    }
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32FirstW(snap, &pe)) {
        CloseHandle(snap);
        return 0;
    }
    do {
        if (pe.th32ProcessID == self) {
            const DWORD parent = pe.th32ParentProcessID;
            CloseHandle(snap);
            return parent;
        }
    } while (Process32NextW(snap, &pe));
    CloseHandle(snap);
    return 0;
}

DWORD GetTrayServiceProcessId() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        return 0;
    }
    SC_HANDLE svc = OpenServiceW(scm, ZSO_SERVICE_NAME, SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        return 0;
    }
    SERVICE_STATUS_PROCESS ssp{};
    DWORD need = 0;
    if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp),
                              &need)) {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return 0;
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ssp.dwProcessId;
}

// Если служба остановлена — запускаем, ждём Running и выходим (п.1). Иначе продолжаем.
void TryStartServiceAndExitIfWasStopped() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        return;
    }
    SC_HANDLE svc = OpenServiceW(scm, ZSO_SERVICE_NAME, SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        return;
    }
    SERVICE_STATUS ss{};
    if (!QueryServiceStatus(svc, &ss)) {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return;
    }
    if (ss.dwCurrentState == SERVICE_STOPPED) {
        StartServiceW(svc, 0, nullptr);
        for (int i = 0; i < 120; ++i) {
            Sleep(500);
            if (!QueryServiceStatus(svc, &ss)) {
                break;
            }
            if (ss.dwCurrentState == SERVICE_RUNNING) {
                break;
            }
        }
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        ExitProcess(0);
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
}

// П.2: родитель — только процесс службы.
void ExitIfParentIsNotService() {
    const DWORD svcPid = GetTrayServiceProcessId();
    const DWORD parentPid = GetParentProcessId();
    if (!svcPid || !parentPid || parentPid != svcPid) {
        ExitProcess(0);
    }
}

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

void StopServiceFromUi() {
    ZsoStopServiceViaRpc();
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
            HMENU hMenu = CreatePopupMenu();
            if (hMenu) {
                AppendMenuW(hMenu, MF_STRING, ID_TRAY_OPEN, L"Открыть");
                AppendMenuW(hMenu, MF_STRING, ID_TRAY_EXIT, L"Выход");
                POINT pt{};
                GetCursorPos(&pt);
                SetForegroundWindow(hwnd);
                TrackPopupMenu(hMenu, TPM_RIGHTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON, pt.x, pt.y, 0,
                               hwnd, nullptr);
                DestroyMenu(hMenu);
            }
        }
        return 0;

    case WM_COMMAND: {
        const int id = LOWORD(wParam);
        if (id == IDM_FILE_EXIT || id == ID_TRAY_EXIT) {
            StopServiceFromUi();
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
    TryStartServiceAndExitIfWasStopped();
    ExitIfParentIsNotService();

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
