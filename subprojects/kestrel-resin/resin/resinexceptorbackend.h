/*
 * Copyright (C) 2016-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_EXCEPTOR_BACKEND_H__
#define __RESIN_EXCEPTOR_BACKEND_H__

#include "resinexceptor.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL void _resin_exceptor_backend_prepare_to_fork (void);
G_GNUC_INTERNAL void _resin_exceptor_backend_recover_from_fork_in_parent (void);
G_GNUC_INTERNAL void _resin_exceptor_backend_recover_from_fork_in_child (void);

#define RESIN_TYPE_EXCEPTOR_BACKEND (resin_exceptor_backend_get_type ())
G_DECLARE_FINAL_TYPE (ResinExceptorBackend, resin_exceptor_backend, RESIN,
                      EXCEPTOR_BACKEND, GObject)

G_GNUC_INTERNAL ResinExceptorBackend * resin_exceptor_backend_new (
    ResinExceptionHandler handler, gpointer user_data);
#ifdef HAVE_DARWIN
G_GNUC_INTERNAL void _resin_exceptor_backend_prepare_try (
    ResinExceptorBackend * self);
G_GNUC_INTERNAL gboolean _resin_exceptor_backend_supports_thread_ports (void);
#endif

G_GNUC_INTERNAL ResinExceptorMode _resin_exceptor_get_mode (void);
G_GNUC_INTERNAL gboolean _resin_exceptor_handle_scope_exception (
    ResinExceptionDetails * details, gpointer user_data);

G_END_DECLS

#endif
