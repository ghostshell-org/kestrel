/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020-2021 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2021 Abdelrahman Eid <hot3eed@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_CORE_H__
#define __RESIN_QUICK_CORE_H__

#include "resinquickscript.h"
#include "resinquickscriptbackend-priv.h"

#include <ffi.h>
#include <resin/resinexceptor.h>

#define RESIN_QUICK_CORE_ATOM(core, name) \
    core->G_PASTE (atom_for_, name)

#define RESIN_QUICK_SCOPE_INIT(core) { core, NULL, }

G_BEGIN_DECLS

typedef struct _ResinQuickCore ResinQuickCore;
typedef struct _ResinQuickInterceptor ResinQuickInterceptor;
typedef struct _ResinQuickStalker ResinQuickStalker;
typedef struct _ResinQuickScope ResinQuickScope;
typedef struct _ResinQuickWeakRef ResinQuickWeakRef;

typedef struct _ResinQuickScheduledCallback ResinQuickScheduledCallback;
typedef struct _ResinQuickExceptionSink ResinQuickExceptionSink;
typedef struct _ResinQuickMessageSink ResinQuickMessageSink;

typedef struct _ResinQuickInt64 ResinQuickInt64;
typedef struct _ResinQuickUInt64 ResinQuickUInt64;
typedef struct _ResinQuickNativePointer ResinQuickNativePointer;
typedef struct _ResinQuickCpuContext ResinQuickCpuContext;
typedef guint ResinQuickCpuContextAccess;
typedef struct _ResinQuickNativeResource ResinQuickNativeResource;
typedef struct _ResinQuickKernelResource ResinQuickKernelResource;
typedef struct _ResinQuickNativeCallback ResinQuickNativeCallback;

typedef void (* ResinQuickWeakNotify) (gpointer data);
typedef void (* ResinQuickFlushNotify) (gpointer data);
typedef void (* ResinQuickMessageEmitter) (const gchar * message, GBytes * data,
    gpointer user_data);
typedef void (* ResinQuickKernelDestroyNotify) (ResinAddress data);

struct _ResinQuickCore
{
  ResinQuickScript * script;
  ResinQuickScriptBackend * backend;
  ResinESProgram * program;
  ResinQuickInterceptor * interceptor;
  ResinQuickStalker * stalker;
  ResinQuickMessageEmitter message_emitter;
  gpointer message_emitter_data;
  ResinScriptScheduler * scheduler;
  ResinExceptor * exceptor;
  JSRuntime * rt;
  JSContext * ctx;
  GHashTable * module_data;
  ResinQuickScope * current_scope;
  ResinThreadId current_owner;
  ResinThreadId transaction_released_owner;

  GRecMutex * mutex;
  guint usage_count;
  guint mutex_depth;
  ResinQuickFlushNotify flush_notify;
  gpointer flush_data;
  GDestroyNotify flush_data_destroy;

  GMainLoop * event_loop;
  GMutex event_mutex;
  GCond event_cond;
  guint event_count;
  gboolean event_source_available;

  ResinQuickExceptionSink * unhandled_exception_sink;
  ResinQuickMessageSink * incoming_message_sink;

  JSValue on_global_get;
  JSValue global_receiver;

  GHashTable * weak_callbacks;
  guint next_weak_callback_id;
  JSValue weak_objects;
  JSValue weak_map_ctor;
  JSValue weak_map_get_method;
  JSValue weak_map_set_method;
  JSValue weak_map_delete_method;
  GQueue pending_weak_refs;
  GSource * pending_weak_source;

  GHashTable * scheduled_callbacks;
  guint next_callback_id;

  GHashTable * workers;

  GHashTable * subclasses;

  JSClassID weak_ref_class;
  JSClassID int64_class;
  JSClassID uint64_class;
  JSClassID native_pointer_class;
  JSValue native_pointer_proto;
  JSClassID native_resource_class;
  JSClassID kernel_resource_class;
  JSClassID native_function_class;
  JSClassID system_function_class;
  JSClassID native_callback_class;
  JSClassID callback_context_class;
  JSClassID cpu_context_class;
  JSClassID match_pattern_class;
  JSClassID source_map_class;
  JSValue source_map_ctor;
  JSClassID worker_class;

#define RESIN_DECLARE_ATOM(id) \
    JSAtom G_PASTE (atom_for_, id)

  RESIN_DECLARE_ATOM (abi);
  RESIN_DECLARE_ATOM (access);
  RESIN_DECLARE_ATOM (address);
  RESIN_DECLARE_ATOM (autoClose);
  RESIN_DECLARE_ATOM (base);
  RESIN_DECLARE_ATOM (cachedInput);
  RESIN_DECLARE_ATOM (cachedOutput);
  RESIN_DECLARE_ATOM (context);
  RESIN_DECLARE_ATOM (entrypoint);
  RESIN_DECLARE_ATOM (exceptions);
  RESIN_DECLARE_ATOM (file);
  RESIN_DECLARE_ATOM (handle);
  RESIN_DECLARE_ATOM (id);
  RESIN_DECLARE_ATOM (ip);
  RESIN_DECLARE_ATOM (isGlobal);
  RESIN_DECLARE_ATOM (length);
  RESIN_DECLARE_ATOM (memory);
  RESIN_DECLARE_ATOM (message);
  RESIN_DECLARE_ATOM (module);
  RESIN_DECLARE_ATOM (name);
  RESIN_DECLARE_ATOM (nativeContext);
  RESIN_DECLARE_ATOM (offset);
  RESIN_DECLARE_ATOM (operation);
  RESIN_DECLARE_ATOM (parameter);
  RESIN_DECLARE_ATOM (path);
  RESIN_DECLARE_ATOM (pc);
  RESIN_DECLARE_ATOM (port);
  RESIN_DECLARE_ATOM (protection);
  RESIN_DECLARE_ATOM (prototype);
  RESIN_DECLARE_ATOM (read);
  RESIN_DECLARE_ATOM (resource);
  RESIN_DECLARE_ATOM (routine);
  RESIN_DECLARE_ATOM (scheduling);
  RESIN_DECLARE_ATOM (section);
  RESIN_DECLARE_ATOM (size);
  RESIN_DECLARE_ATOM (slot);
  RESIN_DECLARE_ATOM (state);
  RESIN_DECLARE_ATOM (system_error);
  RESIN_DECLARE_ATOM (toolchain);
  RESIN_DECLARE_ATOM (traps);
  RESIN_DECLARE_ATOM (type);
  RESIN_DECLARE_ATOM (value);
  RESIN_DECLARE_ATOM (written);

#if defined (HAVE_I386)
  RESIN_DECLARE_ATOM (disp);
  RESIN_DECLARE_ATOM (index);
  RESIN_DECLARE_ATOM (scale);
  RESIN_DECLARE_ATOM (segment);
#elif defined (HAVE_ARM)
  RESIN_DECLARE_ATOM (disp);
  RESIN_DECLARE_ATOM (index);
  RESIN_DECLARE_ATOM (scale);
  RESIN_DECLARE_ATOM (shift);
  RESIN_DECLARE_ATOM (subtracted);
  RESIN_DECLARE_ATOM (vectorIndex);
#elif defined (HAVE_ARM64)
  RESIN_DECLARE_ATOM (disp);
  RESIN_DECLARE_ATOM (ext);
  RESIN_DECLARE_ATOM (index);
  RESIN_DECLARE_ATOM (shift);
  RESIN_DECLARE_ATOM (vas);
  RESIN_DECLARE_ATOM (vectorIndex);
#elif defined (HAVE_MIPS)
  RESIN_DECLARE_ATOM (disp);
#endif

#undef RESIN_DECLARE_ATOM
};

struct _ResinQuickScope
{
  ResinQuickCore * core;
  ResinQuickScope * previous_scope;
  ResinThreadId previous_owner;
  guint previous_mutex_depth;
  JSRuntimeThreadState thread_state;

  GQueue tick_callbacks;
  GQueue scheduled_sources;

  gint pending_stalker_level;
  ResinStalkerTransformer * pending_stalker_transformer;
  ResinEventSink * pending_stalker_sink;
};

struct _ResinQuickInt64
{
  gint64 value;
};

struct _ResinQuickUInt64
{
  guint64 value;
};

struct _ResinQuickNativePointer
{
  gpointer value;
};

struct _ResinQuickCpuContext
{
  JSValue wrapper;
  ResinCpuContext * handle;
  ResinQuickCpuContextAccess access;
  ResinCpuContext storage;

  ResinQuickCore * core;
};

enum _ResinQuickCpuContextAccess
{
  RESIN_CPU_CONTEXT_READONLY = 1,
  RESIN_CPU_CONTEXT_READWRITE
};

struct _ResinQuickNativeResource
{
  ResinQuickNativePointer native_pointer;

  gint ref_count;
  gsize size;
  gboolean owns_pages;
  GDestroyNotify notify;
};

struct _ResinQuickKernelResource
{
  ResinQuickUInt64 u64;

  ResinQuickKernelDestroyNotify notify;
};

struct _ResinQuickNativeCallback
{
  ResinQuickNativePointer native_pointer;

  JSValue wrapper;
  JSValue func;
  ffi_closure * closure;
  ffi_cif cif;
  ffi_type ** atypes;
  GSList * data;

  ResinQuickCore * core;
};

G_GNUC_INTERNAL void _resin_quick_core_init (ResinQuickCore * self,
    ResinQuickScript * script, JSContext * ctx, JSValue ns, GRecMutex * mutex,
    ResinESProgram * program, ResinQuickInterceptor * interceptor,
    ResinQuickStalker * stalker, ResinQuickMessageEmitter message_emitter,
    gpointer message_emitter_data, ResinScriptScheduler * scheduler);
G_GNUC_INTERNAL void _resin_quick_core_define_system_error_accessors (
    ResinQuickCore * self, JSValue proto, JSCFunction * getter,
    JSCFunction * setter);

G_GNUC_INTERNAL gboolean _resin_quick_core_flush (ResinQuickCore * self,
    ResinQuickFlushNotify flush_notify, gpointer flush_data,
    GDestroyNotify flush_data_destroy);
G_GNUC_INTERNAL void _resin_quick_core_dispose (ResinQuickCore * self);
G_GNUC_INTERNAL void _resin_quick_core_finalize (ResinQuickCore * self);

G_GNUC_INTERNAL void _resin_quick_core_pin (ResinQuickCore * self);
G_GNUC_INTERNAL void _resin_quick_core_unpin (ResinQuickCore * self);

G_GNUC_INTERNAL void _resin_quick_core_on_unhandled_exception (
    ResinQuickCore * self, JSValue exception);

G_GNUC_INTERNAL void _resin_quick_core_post (ResinQuickCore * self,
    const gchar * message, GBytes * data);

G_GNUC_INTERNAL void _resin_quick_core_push_job (ResinQuickCore * self,
    ResinScriptJobFunc job_func, gpointer data, GDestroyNotify data_destroy);

G_GNUC_INTERNAL void _resin_quick_core_store_module_data (ResinQuickCore * self,
    const gchar * key, gpointer value);
G_GNUC_INTERNAL gpointer _resin_quick_core_load_module_data (ResinQuickCore * self,
    const gchar * key);

G_GNUC_INTERNAL void _resin_quick_scope_enter (ResinQuickScope * self,
    ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_scope_suspend (ResinQuickScope * self);
G_GNUC_INTERNAL void _resin_quick_scope_resume (ResinQuickScope * self);
G_GNUC_INTERNAL JSValue _resin_quick_scope_call (ResinQuickScope * self,
    JSValueConst func_obj, JSValueConst this_obj, int argc,
    JSValueConst * argv);
G_GNUC_INTERNAL gboolean _resin_quick_scope_call_void (ResinQuickScope * self,
    JSValueConst func_obj, JSValueConst this_obj, int argc,
    JSValueConst * argv);
G_GNUC_INTERNAL void _resin_quick_scope_catch_and_emit (ResinQuickScope * self);
G_GNUC_INTERNAL void _resin_quick_scope_perform_pending_io (ResinQuickScope * self);
G_GNUC_INTERNAL void _resin_quick_scope_leave (ResinQuickScope * self);

G_END_DECLS

#endif
