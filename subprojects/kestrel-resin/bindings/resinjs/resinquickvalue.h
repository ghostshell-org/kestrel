/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_VALUE_H__
#define __RESIN_QUICK_VALUE_H__

#include "resinquickcore.h"

G_BEGIN_DECLS

typedef struct _ResinQuickArgs ResinQuickArgs;
typedef guint ResinQuickMatchResult;

struct _ResinQuickArgs
{
  JSContext * ctx;
  int count;
  JSValueConst * elements;

  ResinQuickCore * core;

  GArray * values;
  GSList * cstrings;
  GSList * arrays;
  GSList * bytes;
  GSList * match_patterns;
};

enum _ResinQuickMatchResult
{
  RESIN_QUICK_MATCH_CONTINUE,
  RESIN_QUICK_MATCH_STOP,
  RESIN_QUICK_MATCH_ERROR
};

G_GNUC_INTERNAL void _resin_quick_args_init (ResinQuickArgs * args,
    JSContext * ctx, int count, JSValueConst * elements, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_args_destroy (ResinQuickArgs * args);
G_GNUC_INTERNAL gboolean _resin_quick_args_parse (ResinQuickArgs * self,
    const gchar * format, ...);
G_GNUC_INTERNAL GBytes * _resin_quick_args_steal_bytes (ResinQuickArgs * self,
    GBytes * bytes);

G_GNUC_INTERNAL gboolean _resin_quick_string_get (JSContext * ctx,
    JSValueConst val, const char ** str);

G_GNUC_INTERNAL gboolean _resin_quick_bytes_get (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, GBytes ** bytes);
G_GNUC_INTERNAL gboolean _resin_quick_bytes_parse (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, GBytes ** bytes);

G_GNUC_INTERNAL gboolean _resin_quick_boolean_get (JSContext * ctx,
    JSValueConst val, gboolean * b);

G_GNUC_INTERNAL gboolean _resin_quick_int_get (JSContext * ctx, JSValueConst val,
    gint * i);

G_GNUC_INTERNAL gboolean _resin_quick_uint_get (JSContext * ctx, JSValueConst val,
    guint * u);

G_GNUC_INTERNAL JSValue _resin_quick_int64_new (JSContext * ctx, gint64 i,
    ResinQuickCore * core);
G_GNUC_INTERNAL gboolean _resin_quick_int64_unwrap (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, ResinQuickInt64 ** instance);
G_GNUC_INTERNAL gboolean _resin_quick_int64_get (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, gint64 * i);
G_GNUC_INTERNAL gboolean _resin_quick_int64_parse (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, gint64 * i);

G_GNUC_INTERNAL JSValue _resin_quick_uint64_new (JSContext * ctx, guint64 u,
    ResinQuickCore * core);
G_GNUC_INTERNAL gboolean _resin_quick_uint64_unwrap (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, ResinQuickUInt64 ** instance);
G_GNUC_INTERNAL gboolean _resin_quick_uint64_get (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, guint64 * u);
G_GNUC_INTERNAL gboolean _resin_quick_uint64_parse (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, guint64 * u);

G_GNUC_INTERNAL gboolean _resin_quick_size_get (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, gsize * size);
G_GNUC_INTERNAL gboolean _resin_quick_ssize_get (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, gssize * size);

G_GNUC_INTERNAL gboolean _resin_quick_float64_get (JSContext * ctx,
    JSValueConst val, gdouble * d);

G_GNUC_INTERNAL JSValue _resin_quick_enum_new (JSContext * ctx,
    gint value, GType type);
G_GNUC_INTERNAL gboolean _resin_quick_enum_get (JSContext * ctx,
    JSValueConst val, GType type, gint * value);

G_GNUC_INTERNAL JSValue _resin_quick_native_pointer_new (JSContext * ctx,
    gpointer ptr, ResinQuickCore * core);
G_GNUC_INTERNAL gboolean _resin_quick_native_pointer_unwrap (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, ResinQuickNativePointer ** instance);
G_GNUC_INTERNAL gboolean _resin_quick_native_pointer_get (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, gpointer * ptr);
G_GNUC_INTERNAL gboolean _resin_quick_native_pointer_try_get (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, gpointer * ptr);
G_GNUC_INTERNAL gboolean _resin_quick_native_pointer_parse (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, gpointer * ptr);

G_GNUC_INTERNAL JSValue _resin_quick_native_resource_new (JSContext * ctx,
    gpointer data, GDestroyNotify notify, ResinQuickCore * core);
G_GNUC_INTERNAL JSValue _resin_quick_native_resource_new_from_pages (
    JSContext * ctx, gpointer data, gsize size, ResinQuickCore * core);
G_GNUC_INTERNAL ResinQuickNativeResource * _resin_quick_native_resource_try_get (
    JSContext * ctx, JSValueConst val, ResinQuickCore * core);
G_GNUC_INTERNAL ResinQuickNativeResource * _resin_quick_native_resource_ref (
    ResinQuickNativeResource * resource);
G_GNUC_INTERNAL void _resin_quick_native_resource_unref (
    ResinQuickNativeResource * resource);
G_GNUC_INTERNAL JSValue _resin_quick_kernel_resource_new (JSContext * ctx,
    ResinAddress data, ResinQuickKernelDestroyNotify notify, ResinQuickCore * core);

G_GNUC_INTERNAL JSValue _resin_quick_cpu_context_new (JSContext * ctx,
    ResinCpuContext * handle, ResinQuickCpuContextAccess access,
    ResinQuickCore * core, ResinQuickCpuContext ** cpu_context);
G_GNUC_INTERNAL void _resin_quick_cpu_context_reset (ResinQuickCpuContext * self,
    ResinCpuContext * handle, ResinQuickCpuContextAccess access);
G_GNUC_INTERNAL void _resin_quick_cpu_context_make_read_only (
    ResinQuickCpuContext * self);
G_GNUC_INTERNAL gboolean _resin_quick_cpu_context_unwrap (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, ResinQuickCpuContext ** cpu_context);
G_GNUC_INTERNAL gboolean _resin_quick_cpu_context_get (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, ResinCpuContext ** cpu_context);

G_GNUC_INTERNAL JSValue _resin_quick_thread_state_new (JSContext * ctx,
    ResinThreadState state);

G_GNUC_INTERNAL JSValue _resin_quick_range_details_new (JSContext * ctx,
    const ResinRangeDetails * details, ResinQuickCore * core);

G_GNUC_INTERNAL JSValue _resin_quick_memory_range_new (JSContext * ctx,
    const ResinMemoryRange * range, ResinQuickCore * core);
G_GNUC_INTERNAL gboolean _resin_quick_memory_ranges_get (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, GArray ** ranges);
G_GNUC_INTERNAL gboolean _resin_quick_memory_range_get (JSContext * ctx,
    JSValueConst val, ResinQuickCore * core, ResinMemoryRange * range);

G_GNUC_INTERNAL JSValue _resin_quick_page_protection_new (JSContext * ctx,
    ResinPageProtection prot);
G_GNUC_INTERNAL gboolean _resin_quick_page_protection_get (JSContext * ctx,
    JSValueConst val, ResinPageProtection * prot);

G_GNUC_INTERNAL JSValue _resin_quick_memory_operation_new (JSContext * ctx,
    ResinMemoryOperation operation);

G_GNUC_INTERNAL gboolean _resin_quick_array_get_length (JSContext * ctx,
    JSValueConst array, ResinQuickCore * core, guint * length);

G_GNUC_INTERNAL void _resin_quick_array_buffer_free (JSRuntime * rt,
    void * opaque, void * ptr);

G_GNUC_INTERNAL gboolean _resin_quick_process_match_result (JSContext * ctx,
    JSValue * val, ResinQuickMatchResult * result);
G_GNUC_INTERNAL JSValue _resin_quick_maybe_call_on_complete (JSContext * ctx,
    ResinQuickMatchResult match_result, JSValue on_complete);

G_GNUC_INTERNAL JSValue _resin_quick_exception_details_new (JSContext * ctx,
    ResinExceptionDetails * details, ResinQuickCore * core,
    ResinQuickCpuContext ** cpu_context);

G_GNUC_INTERNAL JSValue _resin_quick_error_new (JSContext * ctx,
    const gchar * message, ResinQuickCore * core);
G_GNUC_INTERNAL JSValue _resin_quick_error_new_take_error (JSContext * ctx,
    GError ** error, ResinQuickCore * core);

G_GNUC_INTERNAL gboolean _resin_quick_unwrap (JSContext * ctx, JSValue val,
    JSClassID klass, ResinQuickCore * core, gpointer * instance);
G_GNUC_INTERNAL gboolean _resin_quick_try_unwrap (JSValue val, JSClassID klass,
    ResinQuickCore * core, gpointer * instance);
G_GNUC_INTERNAL void _resin_quick_create_class (JSContext * ctx,
    const JSClassDef * def, ResinQuickCore * core, JSClassID * klass,
    JSValue * prototype);
G_GNUC_INTERNAL void _resin_quick_create_subclass (JSContext * ctx,
    const JSClassDef * def, JSClassID parent_class, JSValue parent_prototype,
    ResinQuickCore * core, JSClassID * klass, JSValue * prototype);

G_GNUC_INTERNAL JSValue _resin_quick_throw (JSContext * ctx, const gchar * format,
    ...);
G_GNUC_INTERNAL JSValue _resin_quick_throw_literal (JSContext * ctx,
    const gchar * message);
G_GNUC_INTERNAL JSValue _resin_quick_throw_error (JSContext * ctx,
    GError ** error);
G_GNUC_INTERNAL JSValue _resin_quick_throw_native (JSContext * ctx,
    ResinExceptionDetails * details, ResinQuickCore * core);

G_END_DECLS

#endif
