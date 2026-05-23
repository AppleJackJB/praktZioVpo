#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <wtsapi32.h>
#include <userenv.h>
#include <rpc.h>
#include <vector>
#include <mutex>
#include <string>
#include <ctime>
#include <algorithm>

#include "zso_shared.h"
#include "tray_rpc.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "wtsapi32.lib")
#pragma comment(lib, "userenv.lib")
#pragma comment(lib, "rpcrt4.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "crypt32.lib")

extern "C" {
void* __RPC_USER MIDL_user_allocate(size_t);
void TrayRpcStop(handle_t);
int TrayRpcGetCurrentUser(handle_t, int*, wchar_t**);
int TrayRpcLogin(handle_t, wchar_t*, wchar_t*);
int TrayRpcLogout(handle_t);
int TrayRpcGetLicenseStatus(handle_t, int*, hyper*);
int TrayRpcActivate(handle_t, wchar_t*, int*, hyper*);
int TrayRpcGetAntivirusAvailability(handle_t, int*);
}

struct AuthLicenseState {
    std::wstring username;
    std::wstring accessToken;
    std::wstring refreshToken;
    std::wstring ticketRaw;
    time_t accessExp = 0;
    time_t refreshExp = 0;
    time_t licenseExp = 0;
    time_t tokenRefreshAt = 0;
    time_t licenseRefreshAt = 0;
    bool authenticated = false;
    bool hasLicense = false;
};

static SERVICE_STATUS g_ss{};
static SERVICE_STATUS_HANDLE g_ssh = nullptr;
static HANDLE g_workerDone = nullptr;
static HANDLE g_bgStop = nullptr;
static HANDLE g_bgThread = nullptr;
static std::vector<DWORD> g_children;
static std::mutex g_childMtx;
static std::mutex g_stateMtx;
static AuthLicenseState g_state{};

static std::wstring JsonEscape(const std::wstring& input) {
    std::wstring out;
    out.reserve(input.size());
    for (wchar_t c : input) {
        if (c == L'\\' || c == L'"') {
            out.push_back(L'\\');
        }
        out.push_back(c);
    }
    return out;
}

static bool JsonFindString(const std::wstring& json, const std::wstring& key, std::wstring* out) {
    const std::wstring needle = L"\"" + key + L"\"";
    size_t p = json.find(needle);
    if (p == std::wstring::npos) return false;
    p = json.find(L':', p);
    if (p == std::wstring::npos) return false;
    p = json.find(L'"', p);
    if (p == std::wstring::npos) return false;
    const size_t q = json.find(L'"', p + 1);
    if (q == std::wstring::npos) return false;
    *out = json.substr(p + 1, q - p - 1);
    return true;
}

static bool JsonFindNumber(const std::wstring& json, const std::wstring& key, long long* out) {
    const std::wstring needle = L"\"" + key + L"\"";
    size_t p = json.find(needle);
    if (p == std::wstring::npos) return false;
    p = json.find(L':', p);
    if (p == std::wstring::npos) return false;
    ++p;
    while (p < json.size() && (json[p] == L' ' || json[p] == L'\t')) ++p;
    size_t q = p;
    while (q < json.size() && ((json[q] >= L'0' && json[q] <= L'9') || json[q] == L'-')) ++q;
    if (q == p) return false;
    *out = _wtoll(json.substr(p, q - p).c_str());
    return true;
}

static time_t ParseIsoDate(const std::wstring& value) {
    int y = 0, m = 0, d = 0, hh = 0, mm = 0, ss = 0;
    if (swscanf_s(value.c_str(), L"%d-%d-%dT%d:%d:%d", &y, &m, &d, &hh, &mm, &ss) < 6) return 0;
    std::tm t{};
    t.tm_year = y - 1900;
    t.tm_mon = m - 1;
    t.tm_mday = d;
    t.tm_hour = hh;
    t.tm_min = mm;
    t.tm_sec = ss;
    t.tm_isdst = -1;
    return _mkgmtime(&t);
}

static std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) {
        return {};
    }
    const int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr,
                                        nullptr);
    if (len <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), &out[0], len, nullptr, nullptr);
    return out;
}

static std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) {
        return {};
    }
    const int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) {
        return {};
    }
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], len);
    return out;
}

static bool HttpPostJson(const wchar_t* path, const std::wstring& payload, const std::wstring& bearer,
                         DWORD* status, std::wstring* response) {
    *status = 0;
    response->clear();
    const std::string bodyUtf8 = WideToUtf8(payload);
    HINTERNET hSession = WinHttpOpen(L"TrayWin32Svc/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return false;
    HINTERNET hConnect = WinHttpConnect(hSession, ZSO_API_HOST, ZSO_API_PORT, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        return false;
    }
    HINTERNET hReq = WinHttpOpenRequest(hConnect, L"POST", path, nullptr, WINHTTP_NO_REFERER,
                                        WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!hReq) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return false;
    }

    DWORD flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                  SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
    WinHttpSetOption(hReq, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof(flags));

    std::wstring headers = L"Content-Type: application/json; charset=utf-8\r\n";
    if (!bearer.empty()) headers += L"Authorization: Bearer " + bearer + L"\r\n";

    const bool sent =
        WinHttpSendRequest(hReq, headers.c_str(), static_cast<DWORD>(-1L),
                           bodyUtf8.empty() ? WINHTTP_NO_REQUEST_DATA : (LPVOID)bodyUtf8.data(),
                           static_cast<DWORD>(bodyUtf8.size()), static_cast<DWORD>(bodyUtf8.size()), 0) &&
        WinHttpReceiveResponse(hReq, nullptr);
    if (sent) {
        DWORD statusSize = sizeof(DWORD);
        WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, status, &statusSize, WINHTTP_NO_HEADER_INDEX);
        std::string raw;
        for (;;) {
            DWORD avail = 0;
            if (!WinHttpQueryDataAvailable(hReq, &avail) || avail == 0) break;
            std::vector<char> buf(avail);
            DWORD read = 0;
            if (!WinHttpReadData(hReq, buf.data(), avail, &read)) break;
            raw.append(buf.data(), read);
        }
        *response = Utf8ToWide(raw);
    }
    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return sent;
}

static void ClearLicenseLocked() {
    g_state.ticketRaw.clear();
    g_state.hasLicense = false;
    g_state.licenseExp = 0;
    g_state.licenseRefreshAt = 0;
}

static void ClearAuthLocked() {
    g_state.username.clear();
    g_state.accessToken.clear();
    g_state.refreshToken.clear();
    g_state.authenticated = false;
    g_state.accessExp = 0;
    g_state.refreshExp = 0;
    g_state.tokenRefreshAt = 0;
    ClearLicenseLocked();
}

static time_t JwtGetExpUnixUtc(const std::wstring& jwt) {
    if (jwt.empty()) {
        return 0;
    }
    const size_t p0 = jwt.find(L'.');
    if (p0 == std::wstring::npos) {
        return 0;
    }
    const size_t p1 = jwt.find(L'.', p0 + 1);
    if (p1 == std::wstring::npos || p1 <= p0 + 1) {
        return 0;
    }
    std::string enc = WideToUtf8(jwt.substr(p0 + 1, p1 - p0 - 1));
    for (char& c : enc) {
        if (c == '-') {
            c = '+';
        } else if (c == '_') {
            c = '/';
        }
    }
    while (enc.size() % 4) {
        enc.push_back('=');
    }
    DWORD cb = 0;
    if (!CryptStringToBinaryA(enc.c_str(), static_cast<DWORD>(enc.size()), CRYPT_STRING_BASE64, nullptr, &cb,
                              nullptr, nullptr)) {
        return 0;
    }
    std::vector<BYTE> buf(cb);
    if (!CryptStringToBinaryA(enc.c_str(), static_cast<DWORD>(enc.size()), CRYPT_STRING_BASE64, buf.data(), &cb,
                              nullptr, nullptr)) {
        return 0;
    }
    const std::string payload(reinterpret_cast<const char*>(buf.data()),
                              reinterpret_cast<const char*>(buf.data()) + cb);
    const size_t ep = payload.find("\"exp\"");
    if (ep == std::string::npos) {
        return 0;
    }
    size_t i = payload.find(':', ep);
    if (i == std::string::npos) {
        return 0;
    }
    ++i;
    while (i < payload.size() && (payload[i] == ' ' || payload[i] == '\t')) {
        ++i;
    }
    long long expv = 0;
    while (i < payload.size() && payload[i] >= '0' && payload[i] <= '9') {
        expv = expv * 10 + (payload[i] - '0');
        ++i;
    }
    if (expv <= 0) {
        return 0;
    }
    return static_cast<time_t>(expv);
}

static void SetTokenExpiryFromJwtsLocked(const std::wstring& access, const std::wstring& refresh) {
    const time_t now = time(nullptr);
    time_t aexp = JwtGetExpUnixUtc(access);
    time_t rexp = JwtGetExpUnixUtc(refresh);
    if (aexp <= now) {
        aexp = now + 15 * 60;
    }
    if (rexp <= now) {
        rexp = now + 7 * 24 * 60 * 60;
    }
    g_state.accessExp = aexp;
    g_state.refreshExp = rexp;
    time_t span = aexp - now;
    if (span < 120) {
        span = 120;
    }
    time_t next = now + span / 2;
    if (next > aexp - 60) {
        next = aexp - 60;
    }
    if (next <= now) {
        next = now + 30;
    }
    g_state.tokenRefreshAt = next;
}

static bool ApplyLicenseTicketFromJsonLocked(const std::wstring& response) {
    g_state.ticketRaw = response;
    std::wstring expStr;
    long long ttl = 0;
    JsonFindString(response, L"expirationDate", &expStr);
    JsonFindNumber(response, L"ttl", &ttl);
    const time_t exp = ParseIsoDate(expStr);
    const time_t now = time(nullptr);
    const time_t nextByTtl = ttl > 0 ? now + static_cast<time_t>(ttl - 30) : now + 60;
    g_state.hasLicense = exp > now;
    g_state.licenseExp = exp;
    g_state.licenseRefreshAt = g_state.hasLicense ? (std::min)(exp - 30, nextByTtl) : now + 30;
    return g_state.hasLicense;
}

static int LoginInternal(const std::wstring& username, const std::wstring& password) {
    const std::wstring body = L"{\"username\":\"" + JsonEscape(username) + L"\",\"password\":\"" +
                              JsonEscape(password) + L"\"}";
    DWORD code = 0;
    std::wstring response;
    if (!HttpPostJson(ZSO_API_AUTH_LOGIN, body, L"", &code, &response)) return ZSO_RPC_E_NETWORK;
    if (code != 200) return ZSO_RPC_E_BAD_CREDENTIALS;

    std::wstring access, refresh;
    if (!JsonFindString(response, L"accessToken", &access) || !JsonFindString(response, L"refreshToken", &refresh)) {
        return ZSO_RPC_E_NETWORK;
    }
    std::lock_guard<std::mutex> lock(g_stateMtx);
    g_state.username = username;
    g_state.accessToken = access;
    g_state.refreshToken = refresh;
    g_state.authenticated = true;
    SetTokenExpiryFromJwtsLocked(access, refresh);
    ClearLicenseLocked();
    return ZSO_RPC_OK;
}

static int RefreshTokensInternal() {
    std::wstring refresh;
    {
        std::lock_guard<std::mutex> lock(g_stateMtx);
        if (!g_state.authenticated || g_state.refreshToken.empty()) return ZSO_RPC_E_AUTH_REQUIRED;
        refresh = g_state.refreshToken;
    }
    const std::wstring body = L"{\"refreshToken\":\"" + JsonEscape(refresh) + L"\"}";
    DWORD code = 0;
    std::wstring response;
    if (!HttpPostJson(ZSO_API_AUTH_REFRESH, body, L"", &code, &response) || code != 200) return ZSO_RPC_E_NETWORK;
    std::wstring access, newRefresh;
    if (!JsonFindString(response, L"accessToken", &access) || !JsonFindString(response, L"refreshToken", &newRefresh)) {
        return ZSO_RPC_E_NETWORK;
    }
    std::lock_guard<std::mutex> lock(g_stateMtx);
    g_state.accessToken = access;
    g_state.refreshToken = newRefresh;
    SetTokenExpiryFromJwtsLocked(access, newRefresh);
    return ZSO_RPC_OK;
}

static int RefreshLicenseInternal() {
    std::wstring token;
    {
        std::lock_guard<std::mutex> lock(g_stateMtx);
        if (!g_state.authenticated) return ZSO_RPC_E_AUTH_REQUIRED;
        token = g_state.accessToken;
    }
    const std::wstring body = L"{\"deviceMac\":\"AA-BB-CC-DD-EE-FF\",\"productId\":\"" ZSO_API_PRODUCT_ID L"\"}";
    DWORD code = 0;
    std::wstring response;
    if (!HttpPostJson(ZSO_API_LICENSE_CHECK, body, token, &code, &response)) return ZSO_RPC_E_NETWORK;
    if (code != 200) {
        std::lock_guard<std::mutex> lock(g_stateMtx);
        ClearLicenseLocked();
        return ZSO_RPC_E_LICENSE_REQUIRED;
    }

    std::lock_guard<std::mutex> lock(g_stateMtx);
    ApplyLicenseTicketFromJsonLocked(response);
    return g_state.hasLicense ? ZSO_RPC_OK : ZSO_RPC_E_LICENSE_REQUIRED;
}

static DWORD WINAPI BackgroundWorker(LPVOID) {
    HANDLE stopEvt = g_bgStop;
    while (WaitForSingleObject(stopEvt, 1000) == WAIT_TIMEOUT) {
        time_t tokenAt = 0;
        time_t licAt = 0;
        bool auth = false;
        bool hasLic = false;
        {
            std::lock_guard<std::mutex> lock(g_stateMtx);
            auth = g_state.authenticated;
            hasLic = g_state.hasLicense;
            tokenAt = g_state.tokenRefreshAt;
            licAt = g_state.licenseRefreshAt;
        }
        const time_t now = time(nullptr);
        if (auth && hasLic && tokenAt != 0 && now >= tokenAt) {
            if (RefreshTokensInternal() != ZSO_RPC_OK) {
                std::lock_guard<std::mutex> lock(g_stateMtx);
                ClearAuthLocked();
            }
        }
        if (auth && hasLic && licAt != 0 && now >= licAt) {
            RefreshLicenseInternal();
        }
    }
    return 0;
}

static void SignalWorkerDone() { if (g_workerDone) SetEvent(g_workerDone); }
static void AddChildPid(DWORD pid) { std::lock_guard<std::mutex> lock(g_childMtx); g_children.push_back(pid); }
static void KillAllChildren() {
    std::lock_guard<std::mutex> lock(g_childMtx);
    for (DWORD pid : g_children) {
        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if (h) { TerminateProcess(h, 1); CloseHandle(h); }
    }
    g_children.clear();
}
static BOOL BuildTrayExePath(WCHAR* out, DWORD cch) {
    if (!GetModuleFileNameW(nullptr, out, cch)) return FALSE;
    WCHAR* slash = wcsrchr(out, L'\\');
    if (!slash) return FALSE;
    *(slash + 1) = L'\0';
    if (wcslen(out) + wcslen(ZSO_TRAY_EXE) + 1 >= cch) return FALSE;
    wcscat_s(out, cch, ZSO_TRAY_EXE);
    return TRUE;
}
static BOOL LaunchTrayInSession(DWORD sessionId) {
    if (sessionId == 0) return FALSE;
    HANDLE hUser = nullptr;
    if (!WTSQueryUserToken(sessionId, &hUser)) return FALSE;
    HANDLE hDup = nullptr;
    if (!DuplicateTokenEx(hUser, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary, &hDup)) {
        CloseHandle(hUser); return FALSE;
    }
    CloseHandle(hUser);
    LPVOID env = nullptr; CreateEnvironmentBlock(&env, hDup, FALSE);
    WCHAR appPath[MAX_PATH]{}; if (!BuildTrayExePath(appPath, MAX_PATH)) { DestroyEnvironmentBlock(env); CloseHandle(hDup); return FALSE; }
    STARTUPINFOW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{}; WCHAR cmd[512]{}; swprintf_s(cmd, L"\"%s\" /background", appPath);
    BOOL ok = CreateProcessAsUserW(hDup, appPath, cmd, nullptr, nullptr, FALSE, CREATE_UNICODE_ENVIRONMENT, env, nullptr, &si, &pi);
    DestroyEnvironmentBlock(env); CloseHandle(hDup);
    if (ok) { AddChildPid(pi.dwProcessId); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
    return ok;
}
static void LaunchForExistingSessions() {
    PWTS_SESSION_INFO p = nullptr; DWORD n = 0;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &p, &n)) return;
    for (DWORD i = 0; i < n; ++i) {
        if (p[i].SessionId != 0 && (p[i].State == WTSActive || p[i].State == WTSConnected)) LaunchTrayInSession(p[i].SessionId);
    }
    WTSFreeMemory(p);
}

extern "C" void TrayRpcStop(handle_t) { RpcMgmtStopServerListening(nullptr); }
extern "C" int TrayRpcGetCurrentUser(handle_t, int* isAuthenticated, wchar_t** username) {
    if (!isAuthenticated || !username) return ZSO_RPC_E_NETWORK;
    std::lock_guard<std::mutex> lock(g_stateMtx);
    *isAuthenticated = g_state.authenticated ? 1 : 0;
    *username = nullptr;
    if (g_state.authenticated) {
        const size_t n = g_state.username.size() + 1;
        *username = (wchar_t*)MIDL_user_allocate(n * sizeof(wchar_t));
        if (!*username) return ZSO_RPC_E_NETWORK;
        wcscpy_s(*username, n, g_state.username.c_str());
    }
    return ZSO_RPC_OK;
}
extern "C" int TrayRpcLogin(handle_t, wchar_t* username, wchar_t* password) {
    if (!username || !password) return ZSO_RPC_E_BAD_CREDENTIALS;
    return LoginInternal(username, password);
}
extern "C" int TrayRpcLogout(handle_t) {
    std::wstring refresh;
    {
        std::lock_guard<std::mutex> lock(g_stateMtx);
        refresh = g_state.refreshToken;
    }
    if (!refresh.empty()) {
        const std::wstring body = L"{\"refreshToken\":\"" + JsonEscape(refresh) + L"\"}";
        DWORD code = 0; std::wstring response;
        HttpPostJson(ZSO_API_AUTH_LOGOUT, body, L"", &code, &response);
    }
    std::lock_guard<std::mutex> lock(g_stateMtx);
    ClearAuthLocked();
    return ZSO_RPC_OK;
}
extern "C" int TrayRpcGetLicenseStatus(handle_t, int* hasLicense, hyper* expiresUnixSeconds) {
    if (!hasLicense || !expiresUnixSeconds) return ZSO_RPC_E_NETWORK;
    {
        std::lock_guard<std::mutex> lock(g_stateMtx);
        if (!g_state.authenticated) return ZSO_RPC_E_AUTH_REQUIRED;
    }
    RefreshLicenseInternal();
    std::lock_guard<std::mutex> lock(g_stateMtx);
    *hasLicense = g_state.hasLicense ? 1 : 0;
    *expiresUnixSeconds = static_cast<hyper>(g_state.licenseExp);
    return g_state.hasLicense ? ZSO_RPC_OK : ZSO_RPC_E_LICENSE_REQUIRED;
}
extern "C" int TrayRpcActivate(handle_t, wchar_t* activationCode, int* hasLicense, hyper* expiresUnixSeconds) {
    if (!activationCode || !hasLicense || !expiresUnixSeconds) return ZSO_RPC_E_ACTIVATION_FAILED;
    std::wstring token;
    {
        std::lock_guard<std::mutex> lock(g_stateMtx);
        if (!g_state.authenticated) return ZSO_RPC_E_AUTH_REQUIRED;
        token = g_state.accessToken;
    }
    const std::wstring body = L"{\"activationKey\":\"" + JsonEscape(activationCode) +
                              L"\",\"deviceMac\":\"AA-BB-CC-DD-EE-FF\",\"deviceName\":\"PC\"}";
    DWORD code = 0; std::wstring response;
    if (!HttpPostJson(ZSO_API_LICENSE_ACTIVATE, body, token, &code, &response) || code != 200) {
        return ZSO_RPC_E_ACTIVATION_FAILED;
    }
    bool parsedOk = false;
    {
        std::lock_guard<std::mutex> lock(g_stateMtx);
        parsedOk = ApplyLicenseTicketFromJsonLocked(response);
    }
    int rc = ZSO_RPC_OK;
    if (!parsedOk) {
        rc = RefreshLicenseInternal();
    }
    std::lock_guard<std::mutex> lock(g_stateMtx);
    *hasLicense = g_state.hasLicense ? 1 : 0;
    *expiresUnixSeconds = static_cast<hyper>(g_state.licenseExp);
    return rc;
}
extern "C" int TrayRpcGetAntivirusAvailability(handle_t, int* isAvailable) {
    if (!isAvailable) return ZSO_RPC_E_NETWORK;
    std::lock_guard<std::mutex> lock(g_stateMtx);
    if (!g_state.authenticated) return ZSO_RPC_E_AUTH_REQUIRED;
    if (!g_state.hasLicense) return ZSO_RPC_E_LICENSE_REQUIRED;
    *isAvailable = 1;
    return ZSO_RPC_OK;
}

static DWORD WINAPI RpcWorker(LPVOID) {
    RPC_STATUS st = RpcServerUseProtseqEpW((RPC_WSTR)L"ncalrpc", RPC_C_PROTSEQ_MAX_REQS_DEFAULT, (RPC_WSTR)ZSO_RPC_ENDPOINT, nullptr);
    if (st != RPC_S_OK) { SignalWorkerDone(); return 1; }
    st = RpcServerRegisterIf2(ZsoTrayStop_v1_0_s_ifspec, nullptr, nullptr, RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH,
                              RPC_C_LISTEN_MAX_CALLS_DEFAULT, static_cast<unsigned>(-1), nullptr);
    if (st != RPC_S_OK) { SignalWorkerDone(); return 1; }
    RpcServerListen(1, RPC_C_LISTEN_MAX_CALLS_DEFAULT, FALSE);
    RpcServerUnregisterIf(ZsoTrayStop_v1_0_s_ifspec, nullptr, FALSE);
    SignalWorkerDone();
    return 0;
}

static void RequestServiceStop() {
    if (g_bgStop) {
        SetEvent(g_bgStop);
    }
    RpcMgmtStopServerListening(nullptr);
}

static DWORD WINAPI ServiceHandlerEx(DWORD ctrl, DWORD evType, LPVOID data, LPVOID) {
    if (ctrl == SERVICE_CONTROL_STOP) {
        if (g_ssh) {
            g_ss.dwCurrentState = SERVICE_STOP_PENDING;
            g_ss.dwControlsAccepted = 0;
            SetServiceStatus(g_ssh, &g_ss);
        }
        RequestServiceStop();
        return NO_ERROR;
    }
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
    g_ss.dwControlsAccepted = SERVICE_ACCEPT_SESSIONCHANGE | SERVICE_ACCEPT_STOP;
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
    g_bgStop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (g_bgStop) {
        g_bgThread = CreateThread(nullptr, 0, BackgroundWorker, nullptr, 0, nullptr);
    }

    Sleep(400);
    LaunchForExistingSessions();

    g_ss.dwCurrentState = SERVICE_RUNNING;
    g_ss.dwControlsAccepted = SERVICE_ACCEPT_SESSIONCHANGE | SERVICE_ACCEPT_STOP;
    SetServiceStatus(g_ssh, &g_ss);

    WaitForSingleObject(g_workerDone, INFINITE);
    if (g_bgStop) {
        SetEvent(g_bgStop);
    }
    if (g_bgThread) {
        WaitForSingleObject(g_bgThread, 5000);
        CloseHandle(g_bgThread);
        g_bgThread = nullptr;
    }
    if (g_bgStop) {
        CloseHandle(g_bgStop);
        g_bgStop = nullptr;
    }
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
