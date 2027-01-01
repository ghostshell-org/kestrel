/*
 * Copyright (C) 2021 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_OBJC_DISPOSE_CLASS_PAIR_MONITOR_H__
#define __RESIN_OBJC_DISPOSE_CLASS_PAIR_MONITOR_H__

#include <resin/resininterceptor.h>

G_BEGIN_DECLS

#define RESIN_TYPE_OBJC_DISPOSE_CLASS_PAIR_MONITOR \
    (resin_objc_dispose_class_pair_monitor_get_type ())
G_DECLARE_FINAL_TYPE (ResinObjcDisposeClassPairMonitor,
                      resin_objc_dispose_class_pair_monitor,
                      RESIN, OBJC_DISPOSE_CLASS_PAIR_MONITOR,
                      GObject)

struct _ResinObjcDisposeClassPairMonitor
{
  GObject parent;
  GRecMutex mutex;
  ResinInterceptor * interceptor;
};

G_GNUC_INTERNAL ResinObjcDisposeClassPairMonitor *
    resin_objc_dispose_class_pair_monitor_obtain (void);

G_END_DECLS

#endif
