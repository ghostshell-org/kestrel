/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020-2021 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2021 Abdelrahman Eid <hot3eed@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_CORE_H__
#define __RESIN_V8_CORE_H__

#include "resinscriptscheduler.h"
#include "resinv8scope.h"
#include "resinv8script.h"
#include "resinv8scriptbackend.h"

#include <resin/resinexceptor.h>
#include <resin/resinprocess.h>
#include <v8.h>
#include <v8-external-memory-accounter.h>

#define RESINJS_NATIVE_POINTER_VALUE(o) \
    GSIZE_TO_POINTER ((o)->GetInternalField (0).As<BigInt> ()->Uint64Value ())
#define RESINJS_CPU_CONTEXT_VALUE(o) \
    ((ResinCpuContext *) (o)->GetAlignedPointerFromInternalField (0, \
        v8::kEmbedderDataTypeTagDefault))

#ifdef HAVE_WINDOWS
# define RESINJS_SYSTEM_ERROR_FIELD "lastError"
#else
# define RESINJS_SYSTEM_ERROR_FIELD "errno"
#endif

struct ResinV8ExceptionSink;
struct ResinV8MessageSink;

typedef void (* ResinV8FlushNotify) (ResinV8Script * script);
typedef void (* ResinV8MessageEmitter) (ResinV8Script * script,
    const gchar * message, GBytes * data);
typedef void (* ResinV8KernelDestroyNotify) (guint64 data);

struct ResinV8Core
{
  ResinV8Script * script;
  ResinV8ScriptBackend * backend;
  ResinV8Core * core;
  ResinV8MessageEmitter message_emitter;
  ResinScriptScheduler * scheduler;
  ResinExceptor * exceptor;
  v8::Isolate * isolate;
  v8::ExternalMemoryAccounter * external_memory;

  ScriptScope * current_scope;
  ResinThreadId current_owner;
  ResinThreadId transaction_released_owner;
  guint usage_count;
  volatile ResinV8FlushNotify flush_notify;

  GMainLoop * event_loop;
  GMutex event_mutex;
  GCond event_cond;
  guint event_count;
  volatile gboolean event_source_available;

  ResinV8ExceptionSink * unhandled_exception_sink;
  ResinV8MessageSink * incoming_message_sink;

  v8::Global<v8::Function> * on_global_get;
  v8::Global<v8::Object> * global_receiver;

  GHashTable * weak_refs;
  guint last_weak_ref_id;
  GQueue pending_weak_callbacks;
  GSource * pending_weak_source;

  GHashTable * scheduled_callbacks;
  guint next_callback_id;

  GHashTable * native_functions;

  GHashTable * native_callbacks;

  GHashTable * native_resources;
  GHashTable * kernel_resources;

  GHashTable * match_patterns;

  GHashTable * source_maps;

  v8::Global<v8::FunctionTemplate> * int64;
  v8::Global<v8::Object> * int64_value;

  v8::Global<v8::FunctionTemplate> * uint64;
  v8::Global<v8::Object> * uint64_value;

  v8::Global<v8::FunctionTemplate> * native_pointer;
  v8::Global<v8::Object> * native_pointer_value;
  v8::Global<v8::String> * handle_key;
  v8::Global<v8::Private> * native_resource_key;

  v8::Global<v8::FunctionTemplate> * native_function;
  v8::Global<v8::String> * abi_key;
  v8::Global<v8::String> * scheduling_key;
  v8::Global<v8::String> * exceptions_key;
  v8::Global<v8::String> * traps_key;
  v8::Global<v8::Object> * native_return_value;
  v8::Global<v8::String> * value_key;
  v8::Global<v8::String> * system_error_key;

  v8::Global<v8::FunctionTemplate> * callback_context;
  v8::Global<v8::Object> * callback_context_value;

  v8::Global<v8::FunctionTemplate> * cpu_context;
  v8::Global<v8::Object> * cpu_context_value;

  v8::Global<v8::FunctionTemplate> * match_pattern;

  v8::Global<v8::FunctionTemplate> * source_map;
};

struct ResinV8NativeResource
{
  gint ref_count;

  v8::Global<v8::Object> * instance;
  gpointer data;
  gsize size;
  gboolean owns_pages;
  GDestroyNotify notify;
  ResinV8Core * core;
};

struct ResinV8KernelResource
{
  v8::Global<v8::Object> * instance;
  ResinAddress data;
  gsize size;
  ResinV8KernelDestroyNotify notify;
  ResinV8Core * core;
};

struct ResinV8ByteArray
{
  v8::Global<v8::Object> * instance;
  gpointer data;
  gsize size;
  ResinV8Core * core;
};

class ResinV8SystemErrorPreservationScope
{
public:
  ResinV8SystemErrorPreservationScope ()
    : saved_error (resin_thread_get_system_error ())
  {
  }

  ~ResinV8SystemErrorPreservationScope ()
  {
    resin_thread_set_system_error (saved_error);
  }

  gint saved_error;
};

G_GNUC_INTERNAL void _resin_v8_core_init (ResinV8Core * self,
    ResinV8Script * script, ResinV8MessageEmitter message_emitter,
    ResinScriptScheduler * scheduler, v8::Isolate * isolate,
    v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_core_realize (ResinV8Core * self);
G_GNUC_INTERNAL gboolean _resin_v8_core_flush (ResinV8Core * self,
    ResinV8FlushNotify flush_notify);
G_GNUC_INTERNAL void _resin_v8_core_notify_flushed (ResinV8Core * self,
    ResinV8FlushNotify func);
G_GNUC_INTERNAL void _resin_v8_core_dispose (ResinV8Core * self);
G_GNUC_INTERNAL void _resin_v8_core_finalize (ResinV8Core * self);

G_GNUC_INTERNAL void _resin_v8_core_pin (ResinV8Core * self);
G_GNUC_INTERNAL void _resin_v8_core_unpin (ResinV8Core * self);

G_GNUC_INTERNAL void _resin_v8_core_on_unhandled_exception (
    ResinV8Core * self, v8::Local<v8::Value> exception);

G_GNUC_INTERNAL void _resin_v8_core_post (ResinV8Core * self, const gchar * message,
    GBytes * data);

G_GNUC_INTERNAL void _resin_v8_core_push_job (ResinV8Core * self,
    ResinScriptJobFunc job_func, gpointer data, GDestroyNotify data_destroy);

#endif
