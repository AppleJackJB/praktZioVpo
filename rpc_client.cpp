#include <windows.h>
#include <rpc.h>
#include <string>

#include "zso_shared.h"
#include "tray_rpc.h"

#pragma comment(lib, "rpcrt4.lib")

void ZsoStopServiceViaRpc() {
    RPC_WSTR binding = nullptr;
    if (RpcStringBindingComposeW(nullptr, (RPC_WSTR)L"ncalrpc", nullptr, (RPC_WSTR)ZSO_RPC_ENDPOINT, nullptr,
                                 &binding) != RPC_S_OK) {
        return;
    }
    handle_t h = nullptr;
    if (RpcBindingFromStringBindingW(binding, &h) != RPC_S_OK) {
        RpcStringFreeW(&binding);
        return;
    }
    RpcStringFreeW(&binding);
    TrayRpcStop(h);
    RpcBindingFree(&h);
}

namespace {
bool CreateBinding(handle_t* out) {
    *out = nullptr;
    RPC_WSTR binding = nullptr;
    if (RpcStringBindingComposeW(nullptr, (RPC_WSTR)L"ncalrpc", nullptr, (RPC_WSTR)ZSO_RPC_ENDPOINT, nullptr,
                                 &binding) != RPC_S_OK) {
        return false;
    }
    const RPC_STATUS st = RpcBindingFromStringBindingW(binding, out);
    RpcStringFreeW(&binding);
    return st == RPC_S_OK && *out != nullptr;
}
}

int ZsoRpcGetCurrentUser(bool* isAuthenticated, std::wstring* username) {
    if (!isAuthenticated || !username) {
        return ZSO_RPC_E_NETWORK;
    }
    handle_t h = nullptr;
    if (!CreateBinding(&h)) {
        return ZSO_RPC_E_NETWORK;
    }

    int auth = 0;
    wchar_t* user = nullptr;
    const int rc = TrayRpcGetCurrentUser(h, &auth, &user);
    *isAuthenticated = auth != 0;
    username->clear();
    if (user) {
        *username = user;
        midl_user_free(user);
    }
    RpcBindingFree(&h);
    return rc;
}

int ZsoRpcLogin(const std::wstring& username, const std::wstring& password) {
    handle_t h = nullptr;
    if (!CreateBinding(&h)) {
        return ZSO_RPC_E_NETWORK;
    }
    const int rc = TrayRpcLogin(h, (wchar_t*)username.c_str(), (wchar_t*)password.c_str());
    RpcBindingFree(&h);
    return rc;
}

int ZsoRpcLogout() {
    handle_t h = nullptr;
    if (!CreateBinding(&h)) {
        return ZSO_RPC_E_NETWORK;
    }
    const int rc = TrayRpcLogout(h);
    RpcBindingFree(&h);
    return rc;
}

int ZsoRpcGetLicenseStatus(bool* hasLicense, long long* expiresUnixSeconds) {
    if (!hasLicense || !expiresUnixSeconds) {
        return ZSO_RPC_E_NETWORK;
    }
    handle_t h = nullptr;
    if (!CreateBinding(&h)) {
        return ZSO_RPC_E_NETWORK;
    }
    int has = 0;
    hyper exp = 0;
    const int rc = TrayRpcGetLicenseStatus(h, &has, &exp);
    *hasLicense = has != 0;
    *expiresUnixSeconds = static_cast<long long>(exp);
    RpcBindingFree(&h);
    return rc;
}

int ZsoRpcActivate(const std::wstring& activationCode, bool* hasLicense, long long* expiresUnixSeconds) {
    if (!hasLicense || !expiresUnixSeconds) {
        return ZSO_RPC_E_NETWORK;
    }
    handle_t h = nullptr;
    if (!CreateBinding(&h)) {
        return ZSO_RPC_E_NETWORK;
    }
    int has = 0;
    hyper exp = 0;
    const int rc = TrayRpcActivate(h, (wchar_t*)activationCode.c_str(), &has, &exp);
    *hasLicense = has != 0;
    *expiresUnixSeconds = static_cast<long long>(exp);
    RpcBindingFree(&h);
    return rc;
}

int ZsoRpcGetAntivirusAvailability(bool* isAvailable) {
    if (!isAvailable) {
        return ZSO_RPC_E_NETWORK;
    }
    handle_t h = nullptr;
    if (!CreateBinding(&h)) {
        return ZSO_RPC_E_NETWORK;
    }
    int available = 0;
    const int rc = TrayRpcGetAntivirusAvailability(h, &available);
    *isAvailable = available != 0;
    RpcBindingFree(&h);
    return rc;
}
