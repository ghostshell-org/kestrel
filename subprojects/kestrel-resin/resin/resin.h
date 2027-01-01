/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_H__
#define __RESIN_H__

#include <resin/resindefs.h>

#include <resin/resinapiresolver.h>
#include <resin/resinbacktracer.h>
#include <resin/resincloak.h>
#include <resin/resincmodule.h>
#include <resin/resincodeallocator.h>
#include <resin/resincodesegment.h>
#include <resin/resincontrolflowgraph.h>
#include <resin/resindarwingrafter.h>
#include <resin/resinelfmodule.h>
#include <resin/resinevent.h>
#include <resin/resineventsink.h>
#include <resin/resinexceptor.h>
#include <resin/resinfunction.h>
#include <resin/resininterceptor.h>
#include <resin/resininvocationcontext.h>
#include <resin/resininvocationlistener.h>
#include <resin/resinkernel.h>
#include <resin/resinlibc.h>
#include <resin/resinmachomodule.h>
#include <resin/resinmapper.h>
#include <resin/resinmemory.h>
#include <resin/resinmemoryaccessmonitor.h>
#include <resin/resinmemorymap.h>
#include <resin/resinmetalarray.h>
#include <resin/resinmetalhash.h>
#include <resin/resinmodule.h>
#include <resin/resinmoduleapiresolver.h>
#include <resin/resinmodulemap.h>
#include <resin/resinmoduleregistry.h>
#include <resin/resinmoduleresolver.h>
#include <resin/resinnativemoduleresolver.h>
#include <resin/resinnativeprocessmemory.h>
#include <resin/resinpemodule.h>
#include <resin/resinprintf.h>
#include <resin/resinprocess.h>
#include <resin/resinprocessmemory.h>
#include <resin/resinreturnaddress.h>
#include <resin/resinspinlock.h>
#include <resin/resinstalker.h>
#include <resin/resinsymbolutil.h>
#include <resin/resinsysinternals.h>
#include <resin/resinthreadregistry.h>
#include <resin/resintls.h>
#include <resin/resinunwindbroker.h>

G_BEGIN_DECLS

RESIN_API void resin_init (void);
RESIN_API void resin_shutdown (void);
RESIN_API void resin_deinit (void);

RESIN_API void resin_init_embedded (void);
RESIN_API void resin_deinit_embedded (void);

RESIN_API void resin_prepare_to_fork (void);
RESIN_API void resin_recover_from_fork_in_parent (void);
RESIN_API void resin_recover_from_fork_in_child (void);

G_END_DECLS

#endif
