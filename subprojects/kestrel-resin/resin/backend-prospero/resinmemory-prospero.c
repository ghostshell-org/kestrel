/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmemory-prospero.h"

void
_resin_prospero_make_code_readable (gconstpointer address,
                                  gsize size)
{
  resin_try_mprotect ((gpointer) address, size, RESIN_PAGE_RWX);
}
