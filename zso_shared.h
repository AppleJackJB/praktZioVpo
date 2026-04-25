#pragma once

#define ZSO_SERVICE_NAME L"ZsoTraySvc"
#define ZSO_RPC_ENDPOINT L"zso_tray_alpc"
#define ZSO_TRAY_EXE L"TrayWin32.exe"

#define ZSO_API_HOST L"localhost"
#define ZSO_API_PORT 8443
#define ZSO_API_AUTH_LOGIN L"/api/auth/login"
#define ZSO_API_AUTH_REFRESH L"/api/auth/refresh"
#define ZSO_API_AUTH_LOGOUT L"/api/auth/logout"
#define ZSO_API_LICENSE_CHECK L"/api/licenses/check"
#define ZSO_API_LICENSE_ACTIVATE L"/api/licenses/activate"
#define ZSO_API_PRODUCT_ID L"1c22e83b-4aa4-4f48-a69a-d7ee33a1f11b"

#define ZSO_RPC_OK 0
#define ZSO_RPC_E_AUTH_REQUIRED 1001
#define ZSO_RPC_E_LICENSE_REQUIRED 1002
#define ZSO_RPC_E_BAD_CREDENTIALS 1003
#define ZSO_RPC_E_ACTIVATION_FAILED 1004
#define ZSO_RPC_E_NETWORK 1005
