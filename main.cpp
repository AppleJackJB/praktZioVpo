#include <windows.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <string>
#include <ctime>

#include "resource.h"
#include "zso_shared.h"

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")

void ZsoStopServiceViaRpc();
int ZsoRpcGetCurrentUser(bool* isAuthenticated, std::wstring* username);
int ZsoRpcLogin(const std::wstring& username, const std::wstring& password);
int ZsoRpcLogout();
int ZsoRpcGetLicenseStatus(bool* hasLicense, long long* expiresUnixSeconds);
int ZsoRpcActivate(const std::wstring& activationCode, bool* hasLicense, long long* expiresUnixSeconds);
int ZsoRpcGetAntivirusAvailability(bool* isAvailable);

namespace {

constexpr UINT WM_TRAYICON = WM_APP + 1;
constexpr UINT UID_TRAYICON = 1;
constexpr wchar_t kMutexName[] = L"Local\\TrayWin32ZSO_SingleInstance";

HWND g_hwnd = nullptr;
UINT g_wmTaskbarCreated = 0;
HANDLE g_hMutex = nullptr;
bool g_startHidden = false;

NOTIFYICONDATAW g_nid{};
constexpr UINT_PTR kPollTimerId = 1;

enum {
    IDC_LOGIN_USER = 1001,
    IDC_LOGIN_PASS,
    IDC_LOGIN_BTN,
    IDC_ACT_CODE,
    IDC_ACT_BTN,
    IDC_LOGOUT_BTN,
    IDC_SCAN_BTN,
    IDC_STATUS
};

HWND g_loginUser = nullptr;
HWND g_loginPass = nullptr;
HWND g_loginBtn = nullptr;
HWND g_actCode = nullptr;
HWND g_actBtn = nullptr;
HWND g_logoutBtn = nullptr;
HWND g_scanBtn = nullptr;
HWND g_status = nullptr;
bool g_authed = false;
bool g_hasLicense = false;
std::wstring g_username;
long long g_exp = 0;

std::wstring FormatTime(long long unixSec) {
    if (unixSec <= 0) return L"";
    std::time_t t = static_cast<time_t>(unixSec);
    std::tm tmv{};
    localtime_s(&tmv, &t);
    wchar_t buf[64]{};
    wcsftime(buf, _countof(buf), L"%d.%m.%Y %H:%M", &tmv);
    return buf;
}

void SetUiState() {
    if (!g_hwnd) return;
    ShowWindow(g_loginUser, g_authed ? SW_HIDE : SW_SHOW);
    ShowWindow(g_loginPass, g_authed ? SW_HIDE : SW_SHOW);
    ShowWindow(g_loginBtn, g_authed ? SW_HIDE : SW_SHOW);
    ShowWindow(g_logoutBtn, g_authed ? SW_SHOW : SW_HIDE);
    ShowWindow(g_actCode, (g_authed && !g_hasLicense) ? SW_SHOW : SW_HIDE);
    ShowWindow(g_actBtn, (g_authed && !g_hasLicense) ? SW_SHOW : SW_HIDE);
    EnableWindow(g_scanBtn, g_authed && g_hasLicense);

    std::wstring text;
    if (!g_authed) {
        text = L"Не выполнен вход. Антивирус заблокирован.";
    } else if (!g_hasLicense) {
        text = L"Пользователь: " + g_username + L". Нет лицензии, введите код активации.";
    } else {
        text = L"Пользователь: " + g_username + L". Лицензия до: " + FormatTime(g_exp);
    }
    SetWindowTextW(g_status, text.c_str());
}

void RefreshStateFromService(bool showErrors) {
    bool authed = false;
    std::wstring user;
    const int userRc = ZsoRpcGetCurrentUser(&authed, &user);
    if (userRc != ZSO_RPC_OK || !authed) {
        g_authed = false;
        g_hasLicense = false;
        g_username.clear();
        g_exp = 0;
        SetUiState();
        return;
    }
    g_authed = true;
    g_username = user;
    bool hasLicense = false;
    long long exp = 0;
    const int licRc = ZsoRpcGetLicenseStatus(&hasLicense, &exp);
    if (licRc == ZSO_RPC_OK) {
        g_hasLicense = hasLicense;
        g_exp = exp;
    } else {
        g_hasLicense = false;
        g_exp = 0;
        if (showErrors && licRc != ZSO_RPC_E_LICENSE_REQUIRED) {
            MessageBoxW(g_hwnd, L"Не удалось получить статус лицензии.", L"Ошибка", MB_ICONERROR);
        }
    }
    SetUiState();
}

std::wstring GetCtrlText(HWND h) {
    const int len = GetWindowTextLengthW(h);
    std::wstring s(len + 1, L'\0');
    if (len > 0) {
        GetWindowTextW(h, &s[0], len + 1);
        s.resize(len);
    } else {
        s.clear();
    }
    return s;
}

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
        g_status = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE, 20, 20, 430, 30, hwnd,
                                 (HMENU)IDC_STATUS, nullptr, nullptr);
        g_loginUser = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                      20, 70, 220, 24, hwnd, (HMENU)IDC_LOGIN_USER, nullptr, nullptr);
        g_loginPass = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_PASSWORD | ES_AUTOHSCROLL,
                                      20, 100, 220, 24, hwnd, (HMENU)IDC_LOGIN_PASS, nullptr, nullptr);
        g_loginBtn = CreateWindowW(L"BUTTON", L"Войти", WS_CHILD | WS_VISIBLE, 250, 85, 90, 30, hwnd,
                                   (HMENU)IDC_LOGIN_BTN, nullptr, nullptr);
        g_logoutBtn = CreateWindowW(L"BUTTON", L"Выйти", WS_CHILD | WS_VISIBLE, 350, 85, 90, 30, hwnd,
                                    (HMENU)IDC_LOGOUT_BTN, nullptr, nullptr);
        g_actCode = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                    20, 150, 220, 24, hwnd, (HMENU)IDC_ACT_CODE, nullptr, nullptr);
        g_actBtn = CreateWindowW(L"BUTTON", L"Активировать", WS_CHILD | WS_VISIBLE, 250, 145, 120, 30, hwnd,
                                 (HMENU)IDC_ACT_BTN, nullptr, nullptr);
        g_scanBtn = CreateWindowW(L"BUTTON", L"Быстрое сканирование", WS_CHILD | WS_VISIBLE, 20, 210, 200, 30, hwnd,
                                  (HMENU)IDC_SCAN_BTN, nullptr, nullptr);
        SetTimer(hwnd, kPollTimerId, 5000, nullptr);
        RefreshStateFromService(false);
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
        } else if (id == IDC_LOGIN_BTN) {
            const std::wstring user = GetCtrlText(g_loginUser);
            const std::wstring pass = GetCtrlText(g_loginPass);
            const int rc = ZsoRpcLogin(user, pass);
            if (rc != ZSO_RPC_OK) {
                MessageBoxW(hwnd, L"Ошибка входа. Проверьте логин/пароль.", L"Аутентификация", MB_ICONERROR);
                g_authed = false;
                g_hasLicense = false;
                SetUiState();
            } else {
                RefreshStateFromService(true);
            }
        } else if (id == IDC_LOGOUT_BTN) {
            ZsoRpcLogout();
            g_authed = false;
            g_hasLicense = false;
            g_username.clear();
            g_exp = 0;
            SetUiState();
        } else if (id == IDC_ACT_BTN) {
            const std::wstring code = GetCtrlText(g_actCode);
            bool hasLicense = false;
            long long exp = 0;
            const int rc = ZsoRpcActivate(code, &hasLicense, &exp);
            if (rc != ZSO_RPC_OK) {
                MessageBoxW(hwnd, L"Ошибка активации. Проверьте код.", L"Активация", MB_ICONERROR);
                g_hasLicense = false;
                SetUiState();
            } else {
                g_hasLicense = hasLicense;
                g_exp = exp;
                SetUiState();
            }
        } else if (id == IDC_SCAN_BTN) {
            bool available = false;
            const int rc = ZsoRpcGetAntivirusAvailability(&available);
            if (rc != ZSO_RPC_OK || !available) {
                MessageBoxW(hwnd, L"Нет активной лицензии. Действие запрещено.", L"Антивирус", MB_ICONWARNING);
            } else {
                MessageBoxW(hwnd, L"Сканирование запущено.", L"Антивирус", MB_OK);
            }
        }
        return 0;
    }
    case WM_TIMER:
        if (wParam == kPollTimerId) {
            RefreshStateFromService(false);
        }
        return 0;

    case WM_CLOSE:
        ShowWindow(hwnd, SW_HIDE);
        return 0;

    case WM_DESTROY:
        KillTimer(hwnd, kPollTimerId);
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
