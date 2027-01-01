/*
 * Copyright (C) 2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESINJS_H__
#define __RESINJS_H__

#include <resin/resin.h>

G_BEGIN_DECLS

RESIN_API void resinjs_prepare_to_fork (void);
RESIN_API void resinjs_recover_from_fork_in_parent (void);
RESIN_API void resinjs_recover_from_fork_in_child (void);

G_END_DECLS

#endif
