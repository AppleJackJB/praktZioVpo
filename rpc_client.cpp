#include <windows.h>
#include <rpc.h>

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
