#include <kestrel-core.h>

#ifdef _WIN32

#include <Windows.h>
#include <stdlib.h>

BOOL WINAPI DllMain(
    HINSTANCE hinstDLL,
    DWORD fdwReason,
    LPVOID lpvReserved)
{
    switch (fdwReason)
    {
        case DLL_PROCESS_ATTACH:
            kestrel_init();
            break;

        case DLL_PROCESS_DETACH:
            kestrel_deinit();
            break;
    }

    return TRUE;
}

#else

__attribute__((constructor))
static void kestrel_init_wrapper(void)
{
    kestrel_init();
}

__attribute__((destructor))
static void kestrel_deinit_wrapper(void)
{
    kestrel_deinit();
}

#endif
