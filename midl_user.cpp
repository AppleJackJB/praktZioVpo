#include <windows.h>
#include <rpc.h>
#include <stdlib.h>

extern "C" void* __RPC_USER MIDL_user_allocate(size_t cb) {
    return malloc(cb);
}

extern "C" void __RPC_USER MIDL_user_free(void* p) {
    free(p);
}
