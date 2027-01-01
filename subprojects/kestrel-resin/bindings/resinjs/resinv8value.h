/*
 * Copyright (C) 2016-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_VALUE_H__
#define __RESIN_V8_VALUE_H__

#include "resinv8core.h"

struct ResinV8Args
{
  const v8::FunctionCallbackInfo<v8::Value> * info;
  ResinV8Core * core;
};

struct ResinV8Property
{
  const gchar * name;
  v8::AccessorNameGetterCallback getter;
  v8::AccessorNameSetterCallbackV2 setter;
};

struct ResinV8Function
{
  const gchar * name;
  v8::FunctionCallback callback;
};

G_GNUC_INTERNAL gboolean _resin_v8_args_parse (const ResinV8Args * args,
    const gchar * format, ...);

G_GNUC_INTERNAL v8::Local<v8::String> _resin_v8_string_new_ascii (
    v8::Isolate * isolate, const gchar * str);

G_GNUC_INTERNAL v8::Local<v8::ArrayBuffer> _resin_v8_array_buffer_new_take (
    v8::Isolate * isolate, gpointer data, gsize size);

G_GNUC_INTERNAL GBytes * _resin_v8_bytes_get (v8::Local<v8::Value> value,
    ResinV8Core * core);
G_GNUC_INTERNAL GBytes * _resin_v8_bytes_parse (v8::Local<v8::Value> value,
    ResinV8Core * core);
G_GNUC_INTERNAL GBytes * _resin_v8_bytes_try_get (v8::Local<v8::Value> value,
    ResinV8Core * core);

G_GNUC_INTERNAL ResinV8NativeResource * _resin_v8_native_resource_new (
    gpointer data, gsize size, GDestroyNotify notify, ResinV8Core * core);
G_GNUC_INTERNAL ResinV8NativeResource * _resin_v8_native_resource_new_from_pages (
    gpointer data, gsize size, ResinV8Core * core);
G_GNUC_INTERNAL ResinV8NativeResource * _resin_v8_native_resource_try_get (
    v8::Local<v8::Value> value, ResinV8Core * core);
G_GNUC_INTERNAL ResinV8NativeResource * _resin_v8_native_resource_ref (
    ResinV8NativeResource * resource);
G_GNUC_INTERNAL void _resin_v8_native_resource_unref (
    ResinV8NativeResource * resource);
G_GNUC_INTERNAL void _resin_v8_native_resource_dispose (
    ResinV8NativeResource * resource);

G_GNUC_INTERNAL ResinV8KernelResource * _resin_v8_kernel_resource_new (
    ResinAddress data, gsize size, ResinV8KernelDestroyNotify notify,
    ResinV8Core * core);
G_GNUC_INTERNAL void _resin_v8_kernel_resource_free (ResinV8KernelResource * block);

G_GNUC_INTERNAL gboolean _resin_v8_int_get (v8::Local<v8::Value> value, gint * i,
    ResinV8Core * core);

G_GNUC_INTERNAL gboolean _resin_v8_uint_get (v8::Local<v8::Value> value,
    guint * u, ResinV8Core * core);

G_GNUC_INTERNAL v8::Local<v8::Object> _resin_v8_int64_new (gint64 value,
    ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_int64_get (v8::Local<v8::Value> value,
    gint64 * i, ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_int64_parse (v8::Local<v8::Value> value,
    gint64 * i, ResinV8Core * core);
G_GNUC_INTERNAL gint64 _resin_v8_int64_get_value (v8::Local<v8::Object> object);
G_GNUC_INTERNAL void _resin_v8_int64_set_value (v8::Local<v8::Object> object,
    gint64 value, v8::Isolate * isolate);

G_GNUC_INTERNAL v8::Local<v8::Object> _resin_v8_uint64_new (guint64 value,
    ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_uint64_get (v8::Local<v8::Value> value,
    guint64 * u, ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_uint64_parse (v8::Local<v8::Value> value,
    guint64 * u, ResinV8Core * core);
G_GNUC_INTERNAL guint64 _resin_v8_uint64_get_value (
    v8::Local<v8::Object> object);
G_GNUC_INTERNAL void _resin_v8_uint64_set_value (v8::Local<v8::Object> object,
    guint64 value, v8::Isolate * isolate);

G_GNUC_INTERNAL gboolean _resin_v8_size_get (v8::Local<v8::Value> value,
    gsize * size, ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_ssize_get (v8::Local<v8::Value> value,
    gssize * size, ResinV8Core * core);

G_GNUC_INTERNAL v8::Local<v8::String> _resin_v8_enum_new (v8::Isolate * isolate,
    gint value, GType type);
G_GNUC_INTERNAL gboolean _resin_v8_enum_get (v8::Local<v8::Value> value,
    GType type, gint * result, ResinV8Core * core);

G_GNUC_INTERNAL v8::Local<v8::Object> _resin_v8_native_pointer_new (
    gpointer address, ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_native_pointer_get (
    v8::Local<v8::Value> value, gpointer * ptr, ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_native_pointer_parse (
    v8::Local<v8::Value> value, gpointer * ptr, ResinV8Core * core);

G_GNUC_INTERNAL void _resin_v8_throw (v8::Isolate * isolate, const gchar * format,
    ...);
G_GNUC_INTERNAL void _resin_v8_throw_literal (v8::Isolate * isolate,
    const gchar * message);
G_GNUC_INTERNAL void _resin_v8_throw_ascii (v8::Isolate * isolate,
    const gchar * format, ...);
G_GNUC_INTERNAL void _resin_v8_throw_ascii_literal (v8::Isolate * isolate,
    const gchar * message);
G_GNUC_INTERNAL void _resin_v8_throw_native (ResinExceptionDetails * details,
    ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_maybe_throw (v8::Isolate * isolate,
    GError ** error);

G_GNUC_INTERNAL v8::Local<v8::Object> _resin_v8_cpu_context_new_immutable (
    const ResinCpuContext * cpu_context, ResinV8Core * core);
G_GNUC_INTERNAL v8::Local<v8::Object> _resin_v8_cpu_context_new_mutable (
    ResinCpuContext * cpu_context, ResinV8Core * core);
G_GNUC_INTERNAL void _resin_v8_cpu_context_free_later (
    v8::Global<v8::Object> * cpu_context, ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_cpu_context_get (
    v8::Local<v8::Value> value, ResinCpuContext ** context, ResinV8Core * core);

G_GNUC_INTERNAL void _resin_v8_parse_exception_details (
    ResinExceptionDetails * details, v8::Local<v8::Object> & exception,
    v8::Local<v8::Object> & cpu_context, ResinV8Core * core);

G_GNUC_INTERNAL v8::Local<v8::Value> _resin_v8_error_new_take_error (
    v8::Isolate * isolate, GError ** error);
G_GNUC_INTERNAL gchar * _resin_v8_error_get_message (v8::Isolate * isolate,
    v8::Local<v8::Value> error);

G_GNUC_INTERNAL const gchar * _resin_v8_thread_state_to_string (
    ResinThreadState state);
G_GNUC_INTERNAL const gchar * _resin_v8_memory_operation_to_string (
    ResinMemoryOperation operation);

G_GNUC_INTERNAL gboolean _resin_v8_object_set (v8::Local<v8::Object> object,
    const gchar * key, v8::Local<v8::Value> value, ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_object_set_int (v8::Local<v8::Object> object,
    const gchar * key, gint value, ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_object_set_uint (v8::Local<v8::Object> object,
    const gchar * key, guint value, ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_object_set_pointer (
    v8::Local<v8::Object> object, const gchar * key, gpointer value,
    ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_object_set_pointer (
    v8::Local<v8::Object> object, const gchar * key, ResinAddress value,
    ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_object_set_uint64 (
    v8::Local<v8::Object> object, const gchar * key, ResinAddress value,
    ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_object_set_enum (v8::Local<v8::Object> object,
    const gchar * key, gint value, GType type, ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_object_set_ascii (
    v8::Local<v8::Object> object, const gchar * key, const gchar * value,
    ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_object_set_utf8 (v8::Local<v8::Object> object,
    const gchar * key, const gchar * value, ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_object_set_page_protection (
    v8::Local<v8::Object> object, const gchar * key, ResinPageProtection prot,
    ResinV8Core * core);

G_GNUC_INTERNAL v8::Local<v8::Object> _resin_v8_range_details_new (
    const ResinRangeDetails * details, ResinV8Core * core);

G_GNUC_INTERNAL GArray * _resin_v8_memory_ranges_get (v8::Local<v8::Value> value,
    ResinV8Core * core);
G_GNUC_INTERNAL gboolean _resin_v8_memory_range_get (v8::Local<v8::Value> value,
    ResinMemoryRange * range, ResinV8Core * core);

G_GNUC_INTERNAL v8::Local<v8::String> _resin_v8_page_protection_new (
    v8::Isolate * isolate, ResinPageProtection prot);
G_GNUC_INTERNAL gboolean _resin_v8_page_protection_get (
    v8::Local<v8::Value> prot_val, ResinPageProtection * prot,
    ResinV8Core * core);

G_GNUC_INTERNAL v8::Local<v8::ObjectTemplate> _resin_v8_create_module (
    const gchar * name, v8::Local<v8::ObjectTemplate> scope,
    v8::Isolate * isolate);
G_GNUC_INTERNAL void _resin_v8_module_add (v8::Local<v8::External> module,
    v8::Local<v8::ObjectTemplate> object, const ResinV8Property * properties,
    v8::Isolate * isolate);
G_GNUC_INTERNAL void _resin_v8_module_add (v8::Local<v8::External> module,
    v8::Local<v8::ObjectTemplate> object, const ResinV8Function * functions,
    v8::Isolate * isolate);
G_GNUC_INTERNAL v8::Local<v8::FunctionTemplate> _resin_v8_create_class (
    const gchar * name, v8::FunctionCallback ctor,
    v8::Local<v8::ObjectTemplate> scope, v8::Local<v8::External> module,
    v8::Isolate * isolate);
G_GNUC_INTERNAL void _resin_v8_class_add_static (
    v8::Local<v8::FunctionTemplate> klass, const ResinV8Property * properties,
    v8::Local<v8::External> module, v8::Isolate * isolate);
G_GNUC_INTERNAL void _resin_v8_class_add_static (
    v8::Local<v8::FunctionTemplate> klass, const ResinV8Function * functions,
    v8::Local<v8::External> module, v8::Isolate * isolate);
G_GNUC_INTERNAL void _resin_v8_class_add (v8::Local<v8::FunctionTemplate> klass,
    const ResinV8Property * properties, v8::Local<v8::External> module,
    v8::Isolate * isolate);
G_GNUC_INTERNAL void _resin_v8_class_add (v8::Local<v8::FunctionTemplate> klass,
    const ResinV8Function * functions, v8::Local<v8::External> module,
    v8::Isolate * isolate);

template <typename T> void _resin_v8_ignore_result (T unused_result) {}

#endif
