#ifndef __KESTREL_WINDOWS_ACCESS_HELPERS_H__
#define __KESTREL_WINDOWS_ACCESS_HELPERS_H__

#define VC_EXTRALEAN
#include <windows.h>
#undef VC_EXTRALEAN

LPCWSTR kestrel_access_get_sddl_string_for_temp_directory (void);

#endif
