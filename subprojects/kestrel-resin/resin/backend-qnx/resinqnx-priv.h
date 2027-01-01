/*
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QNX_PRIV_H__
#define __RESIN_QNX_PRIV_H__

#include "resinmemory.h"

#if GLIB_SIZEOF_VOID_P == 8
# define ElfW(type) Elf64_##type
#else
# define ElfW(type) Elf32_##type
#endif

G_GNUC_INTERNAL ResinPageProtection _resin_page_protection_from_posix (
    const gint flags);

#endif
