#include <windows.h>
#include <wtsapi32.h>
#include <userenv.h>
#include <rpc.h>
#include <vector>
#include <mutex>

#include "zso_shared.h"
#include "tray_rpc.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "wtsapi32.lib")
#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "rpcrt4.lib")

extern "C" void TrayRpcStop(handle_t /*IDL_handle*/);

static SERVICE_STATUS g_ss{};
static SERVICE_STATUS_HANDLE g_ssh = nullptr;
static HANDLE g_workerDone = nullptr;
static std::vector<DWORD> g_children;
static std::mutex g_childMtx;

static void SignalWorkerDone() {
    if (g_workerDone) {
        SetEvent(g_workerDone);
    }
}

static void AddChildPid(DWORD pid) {
    std::lock_guard<std::mutex> lock(g_childMtx);
    g_children.push_back(pid);
}

static void KillAllChildren() {
    std::lock_guard<std::mutex> lock(g_childMtx);
    for (DWORD pid : g_children) {
        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if (h) {
            TerminateProcess(h, 1);
            CloseHandle(h);
        }
    }
    g_children.clear();
}

static BOOL BuildTrayExePath(WCHAR* out, DWORD cch) {
    if (!GetModuleFileNameW(nullptr, out, cch)) {
        return FALSE;
    }
    WCHAR* slash = wcsrchr(out, L'\\');
    if (!slash) {
        return FALSE;
    }
    *(slash + 1) = L'\0';
    if (wcslen(out) + wcslen(ZSO_TRAY_EXE) + 1 >= cch) {
        return FALSE;
    }
    wcscat_s(out, cch, ZSO_TRAY_EXE);
    return TRUE;
}

static BOOL LaunchTrayInSession(DWORD sessionId) {
    if (sessionId == 0) {
        return FALSE;
    }
    HANDLE hUser = nullptr;
    if (!WTSQueryUserToken(sessionId, &hUser)) {
        return FALSE;
    }
    HANDLE hDup = nullptr;
    if (!DuplicateTokenEx(hUser, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary, &hDup)) {
        CloseHandle(hUser);
        return FALSE;
    }
    CloseHandle(hUser);

    LPVOID env = nullptr;
    CreateEnvironmentBlock(&env, hDup, FALSE);

    WCHAR appPath[MAX_PATH]{};
    if (!BuildTrayExePath(appPath, MAX_PATH)) {
        DestroyEnvironmentBlock(env);
        CloseHandle(hDup);
        return FALSE;
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    PROCESS_INFORMATION pi{};
    WCHAR cmd[512]{};
    swprintf_s(cmd, L"\"%s\" /background", appPath);

    BOOL ok = CreateProcessAsUserW(hDup, appPath, cmd, nullptr, nullptr, FALSE,
                                   CREATE_UNICODE_ENVIRONMENT, env, nullptr, &si, &pi);
    DestroyEnvironmentBlock(env);
    CloseHandle(hDup);

    if (ok) {
        AddChildPid(pi.dwProcessId);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    return ok;
}

static void LaunchForExistingSessions() {
    PWTS_SESSION_INFO p = nullptr;
    DWORD n = 0;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &p, &n)) {
        return;
    }
    for (DWORD i = 0; i < n; ++i) {
        if (p[i].SessionId == 0) {
            continue;
        }
        if (p[i].State != WTSActive && p[i].State != WTSConnected) {
            continue;
        }
        LaunchTrayInSession(p[i].SessionId);
    }
    WTSFreeMemory(p);
}

extern "C" void TrayRpcStop(handle_t /*IDL_handle*/) {
    RpcMgmtStopServerListening(nullptr);
}

static DWORD WINAPI RpcWorker(LPVOID) {
    RPC_STATUS st = RpcServerUseProtseqEpW((RPC_WSTR)L"ncalrpc", RPC_C_PROTSEQ_MAX_REQS_DEFAULT,
                                           (RPC_WSTR)ZSO_RPC_ENDPOINT, nullptr);
    if (st != RPC_S_OK) {
        SignalWorkerDone();
        return 1;
    }
    st = RpcServerRegisterIf2(ZsoTrayStop_v1_0_s_ifspec, nullptr, nullptr,
                              RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH, RPC_C_LISTEN_MAX_CALLS_DEFAULT,
                              static_cast<unsigned>(-1), nullptr);
    if (st != RPC_S_OK) {
        SignalWorkerDone();
        return 1;
    }
    RpcServerListen(1, RPC_C_LISTEN_MAX_CALLS_DEFAULT, FALSE);
    RpcServerUnregisterIf(ZsoTrayStop_v1_0_s_ifspec, nullptr, FALSE);
    SignalWorkerDone();
    return 0;
}

static DWORD WINAPI ServiceHandlerEx(DWORD ctrl, DWORD evType, LPVOID data, LPVOID) {
    if (ctrl == SERVICE_CONTROL_SESSIONCHANGE && data) {
        auto* sn = static_cast<WTSSESSION_NOTIFICATION*>(data);
        if (evType == WTS_SESSION_LOGON && sn->cbSize == sizeof(WTSSESSION_NOTIFICATION) &&
            sn->dwSessionId != 0) {
            LaunchTrayInSession(sn->dwSessionId);
        }
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static void WINAPI ServiceMainProc(DWORD, LPWSTR*) {
    g_workerDone = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_workerDone) {
        return;
    }

    g_ssh = RegisterServiceCtrlHandlerExW(ZSO_SERVICE_NAME, ServiceHandlerEx, nullptr);
    if (!g_ssh) {
        CloseHandle(g_workerDone);
        g_workerDone = nullptr;
        return;
    }

    g_ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_ss.dwCurrentState = SERVICE_START_PENDING;
    g_ss.dwControlsAccepted = SERVICE_ACCEPT_SESSIONCHANGE;
    SetServiceStatus(g_ssh, &g_ss);

    HANDLE hThread = CreateThread(nullptr, 0, RpcWorker, nullptr, 0, nullptr);
    if (!hThread) {
        g_ss.dwCurrentState = SERVICE_STOPPED;
        g_ss.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
        SetServiceStatus(g_ssh, &g_ss);
        CloseHandle(g_workerDone);
        g_workerDone = nullptr;
        return;
    }

    Sleep(400);
    LaunchForExistingSessions();

    g_ss.dwCurrentState = SERVICE_RUNNING;
    SetServiceStatus(g_ssh, &g_ss);

    WaitForSingleObject(g_workerDone, INFINITE);
    CloseHandle(hThread);

    KillAllChildren();

    g_ss.dwCurrentState = SERVICE_STOPPED;
    g_ss.dwWin32ExitCode = 0;
    SetServiceStatus(g_ssh, &g_ss);
    CloseHandle(g_workerDone);
    g_workerDone = nullptr;
}

int APIENTRY wWinMain(_In_ HINSTANCE, _In_opt_ HINSTANCE, _In_ LPWSTR, _In_ int) {
    SERVICE_TABLE_ENTRYW tbl[] = {{const_cast<LPWSTR>(ZSO_SERVICE_NAME), ServiceMainProc}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(tbl)) {
        return 1;
    }
    return 0;
}
