#ifndef __KESTREL_WINDOWS_ICON_HELPERS_H__
#define __KESTREL_WINDOWS_ICON_HELPERS_H__

#include "kestrel-core.h"

#define VC_EXTRALEAN
#include <windows.h>
#undef VC_EXTRALEAN

typedef enum _KestrelIconSize KestrelIconSize;

enum _KestrelIconSize
{
  KESTREL_ICON_SMALL,
  KESTREL_ICON_LARGE
};

GVariant * _kestrel_icon_from_process_or_file (DWORD pid, WCHAR * filename, KestrelIconSize size);

GVariant * _kestrel_icon_from_process (DWORD pid, KestrelIconSize size);
GVariant * _kestrel_icon_from_file (WCHAR * filename, KestrelIconSize size);
GVariant * _kestrel_icon_from_resource_url (WCHAR * resource_url, KestrelIconSize size);

GVariant * _kestrel_icon_from_native_icon_handle (HICON icon, KestrelIconSize size);

#endif
