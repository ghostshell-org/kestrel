/*
 * Copyright (C) 2014-2021 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_INIT_H__
#define __RESIN_INIT_H__

#include <capstone.h>
#include <resin/resindefs.h>

typedef void (* ResinDestructorFunc) (void);

G_BEGIN_DECLS

RESIN_API void _resin_register_early_destructor (ResinDestructorFunc destructor);
RESIN_API void _resin_register_destructor (ResinDestructorFunc destructor);

G_END_DECLS

#endif
