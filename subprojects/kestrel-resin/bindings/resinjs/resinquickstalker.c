/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickstalker.h"

#include "resinquickeventsink.h"
#include "resinquickmacros.h"

#include <string.h>
#include <glib/gprintf.h>
#include <resin/resinstalker-priv.h>

#define RESIN_QUICK_TYPE_TRANSFORMER (resin_quick_transformer_get_type ())
#define RESIN_QUICK_TRANSFORMER_CAST(obj) ((ResinQuickTransformer *) (obj))

typedef struct _ResinQuickFollowAnchor ResinQuickFollowAnchor;
typedef struct _ResinQuickTransformer ResinQuickTransformer;
typedef struct _ResinQuickTransformerClass ResinQuickTransformerClass;
typedef struct _ResinQuickIterator ResinQuickIterator;
typedef struct _ResinQuickCallout ResinQuickCallout;
typedef struct _ResinQuickCalloutSite ResinQuickCalloutSite;
typedef struct _ResinQuickCallProbe ResinQuickCallProbe;

struct _ResinQuickFollowAnchor
{
  JSValue arguments;
  GPtrArray * cmodules;

  ResinQuickCore * core;
};

struct _ResinQuickTransformer
{
  GObject object;

  JSValue callback;
  gboolean cacheable;
  ResinQuickCallout * callouts;
  guint n_callouts;
  JSValue encode_data;
  JSValue decode_data;
  GPtrArray * callout_data;

  ResinQuickStalker * parent;
};

struct _ResinQuickTransformerClass
{
  GObjectClass object_class;
};

struct _ResinQuickIterator
{
  ResinStalkerIterator * handle;
  ResinQuickTransformer * transformer;
  gboolean marked_uncacheable;
  ResinQuickInstructionValue * instruction;

  ResinQuickStalker * parent;
};

struct _ResinQuickDefaultIterator
{
  ResinQuickDefaultWriter writer;
  ResinQuickIterator iterator;
};

struct _ResinQuickSpecialIterator
{
  ResinQuickSpecialWriter writer;
  ResinQuickIterator iterator;
};

struct _ResinQuickCallout
{
  JSValue callback;
  JSValue data;

  ResinQuickStalker * parent;
};

struct _ResinQuickCalloutSite
{
  JSValue * data;
  guint32 callout_index;
  guint32 n_pointers;
  guint32 text_size;
  gconstpointer pointers[];
};

struct _ResinQuickCallProbe
{
  JSValue callback;

  ResinQuickStalker * parent;
};

struct _ResinQuickProbeArgs
{
  JSValue wrapper;
  ResinCallDetails * call;
};

static gboolean resin_quick_stalker_on_flush_timer_tick (ResinQuickStalker * self);

RESINJS_DECLARE_GETTER (resinjs_stalker_get_trust_threshold)
RESINJS_DECLARE_SETTER (resinjs_stalker_set_trust_threshold)

RESINJS_DECLARE_GETTER (resinjs_stalker_get_cache_dir)
RESINJS_DECLARE_SETTER (resinjs_stalker_set_cache_dir)

RESINJS_DECLARE_GETTER (resinjs_stalker_get_queue_capacity)
RESINJS_DECLARE_SETTER (resinjs_stalker_set_queue_capacity)

RESINJS_DECLARE_GETTER (resinjs_stalker_get_queue_drain_interval)
RESINJS_DECLARE_SETTER (resinjs_stalker_set_queue_drain_interval)

RESINJS_DECLARE_FUNCTION (resinjs_stalker_flush)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_garbage_collect)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_exclude)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_follow)
static gboolean resin_quick_cache_regions_get (JSContext * ctx, JSValue val,
    ResinQuickCore * core, GArray ** regions);
static void resin_quick_cache_region_clear (ResinStalkerCacheRegion * region);
static gboolean resin_quick_transformer_declare_callouts (
    ResinQuickTransformer * self, JSContext * ctx, JSValue callouts,
    ResinQuickCore * core);
static ResinQuickFollowAnchor * resin_quick_follow_anchor_new (
    ResinQuickStalker * parent, ResinQuickArgs * args, gconstpointer transform,
    gconstpointer on_event, gconstpointer restore);
static void resin_quick_follow_anchor_free (ResinQuickFollowAnchor * self);
static void resin_quick_follow_anchor_hold_cmodule (ResinQuickFollowAnchor * self,
    ResinQuickCModule * cmodule, gconstpointer code);
RESINJS_DECLARE_FUNCTION (resinjs_stalker_unfollow)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_invalidate)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_add_call_probe)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_remove_call_probe)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_parse)

static gboolean resin_quick_transformer_check_cacheable (
    ResinQuickTransformer * self, ResinStalkerIterator * iterator);
static void resin_quick_transformer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_quick_transformer_dispose (GObject * object);
static void resin_quick_callout_data_free (JSValue * data, JSContext * ctx);
G_DEFINE_TYPE_EXTENDED (ResinQuickTransformer,
                        resin_quick_transformer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_STALKER_TRANSFORMER,
                            resin_quick_transformer_iface_init))

static gboolean resin_quick_stalker_iterator_find_declared_callout (
    ResinQuickIterator * self, JSContext * ctx, JSValue callback,
    guint * index);
static JSValue resin_quick_stalker_iterator_put_callout_site (
    ResinQuickIterator * self, JSContext * ctx, guint index, JSValue data);
static gsize resin_quick_callout_site_measure (guint n_pointers,
    gsize text_size);

static JSValue resin_quick_default_iterator_new (ResinQuickStalker * parent,
    ResinQuickDefaultIterator ** iterator);
static void resin_quick_default_iterator_reset (ResinQuickDefaultIterator * self,
    ResinQuickTransformer * transformer, ResinStalkerIterator * handle,
    ResinStalkerOutput * output);
RESINJS_DECLARE_FINALIZER (resinjs_default_iterator_finalize)
RESINJS_DECLARE_GETTER (resinjs_default_iterator_get_memory_access)
RESINJS_DECLARE_FUNCTION (resinjs_default_iterator_next)
RESINJS_DECLARE_FUNCTION (resinjs_default_iterator_keep)
RESINJS_DECLARE_FUNCTION (resinjs_default_iterator_put_callout)
RESINJS_DECLARE_FUNCTION (resinjs_default_iterator_put_chaining_jump)
RESINJS_DECLARE_FUNCTION (resinjs_default_iterator_put_chaining_return)
RESINJS_DECLARE_FUNCTION (resinjs_default_iterator_get_user_data_reg)
RESINJS_DECLARE_FUNCTION (resinjs_default_iterator_release_user_data_reg)
RESINJS_DECLARE_FUNCTION (resinjs_default_iterator_mark_uncacheable)

static JSValue resin_quick_special_iterator_new (ResinQuickStalker * parent,
    ResinQuickSpecialIterator ** iterator);
static void resin_quick_special_iterator_reset (ResinQuickSpecialIterator * self,
    ResinQuickTransformer * transformer, ResinStalkerIterator * handle,
    ResinStalkerOutput * output);
RESINJS_DECLARE_FINALIZER (resinjs_special_iterator_finalize)
RESINJS_DECLARE_GETTER (resinjs_special_iterator_get_memory_access)
RESINJS_DECLARE_FUNCTION (resinjs_special_iterator_next)
RESINJS_DECLARE_FUNCTION (resinjs_special_iterator_keep)
RESINJS_DECLARE_FUNCTION (resinjs_special_iterator_put_callout)
RESINJS_DECLARE_FUNCTION (resinjs_special_iterator_put_chaining_jump)
RESINJS_DECLARE_FUNCTION (resinjs_special_iterator_put_chaining_return)
RESINJS_DECLARE_FUNCTION (resinjs_special_iterator_get_user_data_reg)
RESINJS_DECLARE_FUNCTION (resinjs_special_iterator_release_user_data_reg)
RESINJS_DECLARE_FUNCTION (resinjs_special_iterator_mark_uncacheable)

static void resin_quick_callout_free (ResinQuickCallout * callout);
static void resin_quick_declared_callout_on_invoke (ResinCpuContext * cpu_context,
    gpointer index);
static void resin_quick_callout_site_on_invoke (ResinCpuContext * cpu_context,
    ResinQuickCalloutSite * site);
static void resin_quick_callout_on_invoke (ResinCpuContext * cpu_context,
    ResinQuickCallout * self);
static void resin_quick_callout_invoke (ResinQuickCallout * self,
    ResinCpuContext * cpu_context, ResinQuickTransformer * transformer,
    ResinQuickCalloutSite * site);
static JSValue resin_quick_callout_site_get_data (ResinQuickCalloutSite * self,
    ResinQuickTransformer * transformer, ResinQuickScope * scope);
static ResinQuickTransformer * resin_quick_transformer_get_current (void);

static void resin_quick_call_probe_free (ResinQuickCallProbe * probe);
static void resin_quick_call_probe_on_fire (ResinCallDetails * details,
    ResinQuickCallProbe * self);

static JSValue resin_quick_probe_args_new (ResinQuickStalker * parent,
    ResinQuickProbeArgs ** probe_args);
static void resin_quick_probe_args_reset (ResinQuickProbeArgs * self,
    ResinCallDetails * call);
RESINJS_DECLARE_FINALIZER (resinjs_probe_args_finalize)
static JSValue resinjs_probe_args_get_property (JSContext * ctx, JSValueConst obj,
    JSAtom atom, JSValueConst receiver);
static int resinjs_probe_args_set_property (JSContext * ctx, JSValueConst obj,
    JSAtom atom, JSValueConst value, JSValueConst receiver, int flags);

static ResinQuickDefaultIterator * resin_quick_stalker_obtain_default_iterator (
    ResinQuickStalker * self);
static void resin_quick_stalker_release_default_iterator (ResinQuickStalker * self,
    ResinQuickDefaultIterator * iterator);
static ResinQuickSpecialIterator * resin_quick_stalker_obtain_special_iterator (
    ResinQuickStalker * self);
static void resin_quick_stalker_release_special_iterator (ResinQuickStalker * self,
    ResinQuickSpecialIterator * iterator);
static ResinQuickInstructionValue * resin_quick_stalker_obtain_instruction (
    ResinQuickStalker * self);
static void resin_quick_stalker_release_instruction (ResinQuickStalker * self,
    ResinQuickInstructionValue * value);
static ResinQuickCpuContext * resin_quick_stalker_obtain_cpu_context (
    ResinQuickStalker * self);
static void resin_quick_stalker_release_cpu_context (ResinQuickStalker * self,
    ResinQuickCpuContext * cpu_context);
static ResinQuickProbeArgs * resin_quick_stalker_obtain_probe_args (
    ResinQuickStalker * self);
static void resin_quick_stalker_release_probe_args (ResinQuickStalker * self,
    ResinQuickProbeArgs * args);

static JSValue resin_encode_pointer (JSContext * ctx, gpointer value,
    gboolean stringify, ResinQuickCore * core);

static const JSCFunctionListEntry resinjs_stalker_entries[] =
{
  JS_CGETSET_DEF ("trustThreshold", resinjs_stalker_get_trust_threshold,
      resinjs_stalker_set_trust_threshold),
  JS_CGETSET_DEF ("cacheDir", resinjs_stalker_get_cache_dir,
      resinjs_stalker_set_cache_dir),
  JS_CGETSET_DEF ("queueCapacity", resinjs_stalker_get_queue_capacity,
      resinjs_stalker_set_queue_capacity),
  JS_CGETSET_DEF ("queueDrainInterval", resinjs_stalker_get_queue_drain_interval,
      resinjs_stalker_set_queue_drain_interval),
  JS_CFUNC_DEF ("flush", 0, resinjs_stalker_flush),
  JS_CFUNC_DEF ("garbageCollect", 0, resinjs_stalker_garbage_collect),
  JS_CFUNC_DEF ("_exclude", 0, resinjs_stalker_exclude),
  JS_CFUNC_DEF ("_follow", 0, resinjs_stalker_follow),
  JS_CFUNC_DEF ("unfollow", 0, resinjs_stalker_unfollow),
  JS_CFUNC_DEF ("invalidate", 0, resinjs_stalker_invalidate),
  JS_CFUNC_DEF ("addCallProbe", 0, resinjs_stalker_add_call_probe),
  JS_CFUNC_DEF ("removeCallProbe", 0, resinjs_stalker_remove_call_probe),
  JS_CFUNC_DEF ("_parse", 0, resinjs_stalker_parse),
};

static const JSClassDef resinjs_default_iterator_def =
{
  .class_name = "DefaultIterator",
  .finalizer = resinjs_default_iterator_finalize,
};

static const JSCFunctionListEntry resinjs_default_iterator_entries[] =
{
  JS_CGETSET_DEF ("memoryAccess", resinjs_default_iterator_get_memory_access,
      NULL),
  JS_CFUNC_DEF ("next", 0, resinjs_default_iterator_next),
  JS_CFUNC_DEF ("keep", 0, resinjs_default_iterator_keep),
  JS_CFUNC_DEF ("putCallout", 0, resinjs_default_iterator_put_callout),
  JS_CFUNC_DEF ("putChainingJump", 0,
      resinjs_default_iterator_put_chaining_jump),
  JS_CFUNC_DEF ("putChainingReturn", 0,
      resinjs_default_iterator_put_chaining_return),
  JS_CFUNC_DEF ("getUserDataReg", 0, resinjs_default_iterator_get_user_data_reg),
  JS_CFUNC_DEF ("releaseUserDataReg", 0,
      resinjs_default_iterator_release_user_data_reg),
  JS_CFUNC_DEF ("markUncacheable", 0, resinjs_default_iterator_mark_uncacheable),
};

static const JSClassDef resinjs_special_iterator_def =
{
  .class_name = "SpecialIterator",
  .finalizer = resinjs_special_iterator_finalize,
};

static const JSCFunctionListEntry resinjs_special_iterator_entries[] =
{
  JS_CGETSET_DEF ("memoryAccess", resinjs_special_iterator_get_memory_access,
      NULL),
  JS_CFUNC_DEF ("next", 0, resinjs_special_iterator_next),
  JS_CFUNC_DEF ("keep", 0, resinjs_special_iterator_keep),
  JS_CFUNC_DEF ("putCallout", 0, resinjs_special_iterator_put_callout),
  JS_CFUNC_DEF ("putChainingJump", 0,
      resinjs_special_iterator_put_chaining_jump),
  JS_CFUNC_DEF ("putChainingReturn", 0,
      resinjs_special_iterator_put_chaining_return),
  JS_CFUNC_DEF ("getUserDataReg", 0, resinjs_special_iterator_get_user_data_reg),
  JS_CFUNC_DEF ("releaseUserDataReg", 0,
      resinjs_special_iterator_release_user_data_reg),
  JS_CFUNC_DEF ("markUncacheable", 0, resinjs_special_iterator_mark_uncacheable),
};

static const JSClassExoticMethods resinjs_probe_args_exotic_methods =
{
  .get_property = resinjs_probe_args_get_property,
  .set_property = resinjs_probe_args_set_property,
};

static const JSClassDef resinjs_probe_args_def =
{
  .class_name = "ProbeArguments",
  .finalizer = resinjs_probe_args_finalize,
  .exotic = (JSClassExoticMethods *) &resinjs_probe_args_exotic_methods,
};

void
_resin_quick_stalker_init (ResinQuickStalker * self,
                         JSValue ns,
                         ResinQuickCodeWriter * writer,
                         ResinQuickInstruction * instruction,
                         ResinQuickCModule * cmodule,
                         ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue obj, proto;

  self->writer = writer;
  self->instruction = instruction;
  self->cmodule = cmodule;
  self->core = core;

  self->stalker = NULL;
  self->queue_capacity = 16384;
  self->queue_drain_interval = 250;

  self->flush_timer = NULL;

  _resin_quick_core_store_module_data (core, "stalker", self);

  obj = JS_NewObject (ctx);
  JS_SetPropertyFunctionList (ctx, obj, resinjs_stalker_entries,
      G_N_ELEMENTS (resinjs_stalker_entries));
  JS_DefinePropertyValueStr (ctx, ns, "Stalker", obj, JS_PROP_C_W_E);

  _resin_quick_create_subclass (ctx, &resinjs_default_iterator_def,
      writer->G_PASTE (RESIN_QUICK_DEFAULT_WRITER_FIELD, _class),
      writer->G_PASTE (RESIN_QUICK_DEFAULT_WRITER_FIELD, _proto), core,
      &self->default_iterator_class, &proto);
  JS_SetPropertyFunctionList (ctx, proto,
      resinjs_default_iterator_entries,
      G_N_ELEMENTS (resinjs_default_iterator_entries));

  _resin_quick_create_subclass (ctx, &resinjs_special_iterator_def,
      writer->G_PASTE (RESIN_QUICK_SPECIAL_WRITER_FIELD, _class),
      writer->G_PASTE (RESIN_QUICK_SPECIAL_WRITER_FIELD, _proto), core,
      &self->special_iterator_class, &proto);
  JS_SetPropertyFunctionList (ctx, proto,
      resinjs_special_iterator_entries,
      G_N_ELEMENTS (resinjs_special_iterator_entries));

  _resin_quick_create_class (ctx, &resinjs_probe_args_def, core,
      &self->probe_args_class, &proto);

  resin_quick_default_iterator_new (self, &self->cached_default_iterator);
  self->cached_default_iterator_in_use = FALSE;

  resin_quick_special_iterator_new (self, &self->cached_special_iterator);
  self->cached_special_iterator_in_use = FALSE;

  _resin_quick_instruction_new (ctx, NULL, TRUE, NULL, 0, instruction,
      &self->cached_instruction);
  self->cached_instruction_in_use = FALSE;

  _resin_quick_cpu_context_new (ctx, NULL, RESIN_CPU_CONTEXT_READWRITE, core,
      &self->cached_cpu_context);
  self->cached_cpu_context_in_use = FALSE;

  resin_quick_probe_args_new (self, &self->cached_probe_args);
  self->cached_probe_args_in_use = FALSE;
}

void
_resin_quick_stalker_flush (ResinQuickStalker * self)
{
  ResinQuickCore * core = self->core;
  ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);
  gboolean pending_garbage;

  if (self->stalker == NULL)
    return;

  _resin_quick_scope_suspend (&scope);

  resin_stalker_stop (self->stalker);

  pending_garbage = resin_stalker_garbage_collect (self->stalker);

  _resin_quick_scope_resume (&scope);

  if (pending_garbage)
  {
    if (self->flush_timer == NULL)
    {
      GSource * source;

      source = g_timeout_source_new (10);
      g_source_set_callback (source,
          (GSourceFunc) resin_quick_stalker_on_flush_timer_tick, self, NULL);
      self->flush_timer = source;

      _resin_quick_core_pin (core);
      _resin_quick_scope_suspend (&scope);

      g_source_attach (source,
          resin_script_scheduler_get_js_context (core->scheduler));
      g_source_unref (source);

      _resin_quick_scope_resume (&scope);
    }
  }
  else
  {
    g_object_unref (self->stalker);
    self->stalker = NULL;
  }
}

static gboolean
resin_quick_stalker_on_flush_timer_tick (ResinQuickStalker * self)
{
  gboolean pending_garbage;

  pending_garbage = resin_stalker_garbage_collect (self->stalker);
  if (!pending_garbage)
  {
    ResinQuickCore * core = self->core;
    ResinQuickScope scope;

    _resin_quick_scope_enter (&scope, core);
    _resin_quick_core_unpin (core);
    self->flush_timer = NULL;
    _resin_quick_scope_leave (&scope);
  }

  return pending_garbage;
}

void
_resin_quick_stalker_dispose (ResinQuickStalker * self)
{
  JSContext * ctx = self->core->ctx;

  g_assert (self->flush_timer == NULL);

  JS_FreeValue (ctx, self->cached_probe_args->wrapper);
  JS_FreeValue (ctx, self->cached_cpu_context->wrapper);
  JS_FreeValue (ctx, self->cached_instruction->wrapper);
  JS_FreeValue (ctx, self->cached_special_iterator->writer.wrapper);
  JS_FreeValue (ctx, self->cached_default_iterator->writer.wrapper);
}

void
_resin_quick_stalker_finalize (ResinQuickStalker * self)
{
}

ResinStalker *
_resin_quick_stalker_get (ResinQuickStalker * self)
{
  if (self->stalker == NULL)
    self->stalker = resin_stalker_new ();

  return self->stalker;
}

void
_resin_quick_stalker_process_pending (ResinQuickStalker * self,
                                    ResinQuickScope * scope)
{
  if (scope->pending_stalker_level > 0)
  {
    resin_stalker_follow_me (_resin_quick_stalker_get (self),
        scope->pending_stalker_transformer, scope->pending_stalker_sink);
  }
  else if (scope->pending_stalker_level < 0)
  {
    resin_stalker_unfollow_me (_resin_quick_stalker_get (self));
  }
  scope->pending_stalker_level = 0;

  g_clear_object (&scope->pending_stalker_sink);
  g_clear_object (&scope->pending_stalker_transformer);
}

static ResinQuickStalker *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "stalker");
}

RESINJS_DEFINE_GETTER (resinjs_stalker_get_trust_threshold)
{
  ResinStalker * stalker =
      _resin_quick_stalker_get (resinjs_get_parent_module (core));

  return JS_NewInt32 (ctx, resin_stalker_get_trust_threshold (stalker));
}

RESINJS_DEFINE_SETTER (resinjs_stalker_set_trust_threshold)
{
  ResinStalker * stalker;
  gint threshold;

  stalker = _resin_quick_stalker_get (resinjs_get_parent_module (core));

  if (!_resin_quick_int_get (ctx, val, &threshold))
    return JS_EXCEPTION;

  resin_stalker_set_trust_threshold (stalker, threshold);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_GETTER (resinjs_stalker_get_cache_dir)
{
  ResinStalker * stalker;
  const gchar * path;

  stalker = _resin_quick_stalker_get (resinjs_get_parent_module (core));

  path = resin_stalker_get_cache_dir (stalker);
  if (path == NULL)
    return JS_NULL;

  return JS_NewString (ctx, path);
}

RESINJS_DEFINE_SETTER (resinjs_stalker_set_cache_dir)
{
  ResinStalker * stalker;
  const gchar * path;
  GError * error = NULL;

  stalker = _resin_quick_stalker_get (resinjs_get_parent_module (core));

  if (JS_IsNull (val))
  {
    resin_stalker_set_cache_dir (stalker, NULL, NULL);
    return JS_UNDEFINED;
  }

  if (!_resin_quick_string_get (ctx, val, &path))
    return JS_EXCEPTION;

  resin_stalker_set_cache_dir (stalker, path, &error);

  JS_FreeCString (ctx, path);

  if (error != NULL)
    return _resin_quick_throw_error (ctx, &error);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_GETTER (resinjs_stalker_get_queue_capacity)
{
  ResinQuickStalker * self = resinjs_get_parent_module (core);

  return JS_NewInt32 (ctx, self->queue_capacity);
}

RESINJS_DEFINE_SETTER (resinjs_stalker_set_queue_capacity)
{
  ResinQuickStalker * self = resinjs_get_parent_module (core);

  if (!_resin_quick_uint_get (ctx, val, &self->queue_capacity))
    return JS_EXCEPTION;

  return JS_UNDEFINED;
}

RESINJS_DEFINE_GETTER (resinjs_stalker_get_queue_drain_interval)
{
  ResinQuickStalker * self = resinjs_get_parent_module (core);

  return JS_NewInt32 (ctx, self->queue_drain_interval);
}

RESINJS_DEFINE_SETTER (resinjs_stalker_set_queue_drain_interval)
{
  ResinQuickStalker * self = resinjs_get_parent_module (core);

  if (!_resin_quick_uint_get (ctx, val, &self->queue_drain_interval))
    return JS_EXCEPTION;

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_flush)
{
  ResinStalker * stalker =
      _resin_quick_stalker_get (resinjs_get_parent_module (core));

  resin_stalker_flush (stalker);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_garbage_collect)
{
  ResinStalker * stalker =
      _resin_quick_stalker_get (resinjs_get_parent_module (core));

  resin_stalker_garbage_collect (stalker);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_exclude)
{
  ResinStalker * stalker;
  gpointer base;
  gsize size;
  ResinMemoryRange range;

  stalker = _resin_quick_stalker_get (resinjs_get_parent_module (core));

  if (!_resin_quick_args_parse (args, "pZ", &base, &size))
    return JS_EXCEPTION;

  range.base_address = RESIN_ADDRESS (base);
  range.size = size;

  resin_stalker_exclude (stalker, &range);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_follow)
{
  ResinQuickStalker * parent;
  ResinStalker * stalker;
  ResinThreadId thread_id;
  JSValue transformer_callback_js;
  ResinStalkerTransformerCallback transformer_callback_c;
  ResinQuickEventSinkOptions so;
  gpointer user_data;
  GArray * exclusions;
  const gchar * cache_key;
  JSValue cache_regions_val;
  ResinStalkerUserDataUse cache_user_data_use;
  gpointer cache_restore;
  JSValue cache_callouts, encode_callout_data, decode_callout_data;
  GError * error = NULL;
  ResinQuickTransformer * cbt;
  ResinStalkerTransformer * transformer;
  ResinEventSink * sink;

  parent = resinjs_get_parent_module (core);
  stalker = _resin_quick_stalker_get (parent);

  so.core = core;
  so.main_context = resin_script_scheduler_get_js_context (core->scheduler);
  so.queue_capacity = parent->queue_capacity;
  so.queue_drain_interval = parent->queue_drain_interval;

  if (!_resin_quick_args_parse (args, "ZF*?uF?F?ppRs?OupAFF", &thread_id,
      &transformer_callback_js, &transformer_callback_c, &so.event_mask,
      &so.on_receive, &so.on_call_summary, &so.on_event, &user_data,
      &exclusions, &cache_key, &cache_regions_val, &cache_user_data_use,
      &cache_restore, &cache_callouts, &encode_callout_data,
      &decode_callout_data))
    return JS_EXCEPTION;

  if (cache_key != NULL && !resin_stalker_check_cache_support (stalker, &error))
    return _resin_quick_throw_error (ctx, &error);

  so.user_data = user_data;

  cbt = NULL;
  if (!JS_IsNull (transformer_callback_js))
  {
    cbt = g_object_new (RESIN_QUICK_TYPE_TRANSFORMER, NULL);
    cbt->callback = JS_DupValue (ctx, transformer_callback_js);
    cbt->encode_data = JS_DupValue (ctx, encode_callout_data);
    cbt->decode_data = JS_DupValue (ctx, decode_callout_data);
    cbt->parent = parent;

    transformer = RESIN_STALKER_TRANSFORMER (cbt);
  }
  else if (transformer_callback_c != NULL)
  {
    transformer = resin_stalker_transformer_make_from_callback (
        transformer_callback_c, user_data, NULL);
  }
  else
  {
    transformer = NULL;
  }

  if (cache_key != NULL)
  {
    GArray * cache_regions;
    ResinStalkerTransformer * cacheable_transformer;

    if (!resin_quick_cache_regions_get (ctx, cache_regions_val, core,
        &cache_regions))
    {
      g_clear_object (&transformer);
      return JS_EXCEPTION;
    }

    if (cbt != NULL)
    {
      cbt->cacheable = TRUE;

      if (!resin_quick_transformer_declare_callouts (cbt, ctx, cache_callouts,
          core))
      {
        g_array_free (cache_regions, TRUE);
        g_clear_object (&transformer);
        return JS_EXCEPTION;
      }
    }

    cacheable_transformer = resin_stalker_transformer_make_cacheable (
        transformer, cache_key,
        (const ResinStalkerCacheRegion *) cache_regions->data,
        cache_regions->len, cache_user_data_use,
        RESIN_POINTER_TO_FUNCPTR (ResinStalkerRestoreBlocksFunc, cache_restore),
        user_data, NULL);
    g_array_free (cache_regions, TRUE);
    g_clear_object (&transformer);
    transformer = cacheable_transformer;
  }

  if (exclusions->len != 0)
  {
    ResinStalkerTransformer * excluding_transformer;

    excluding_transformer = resin_stalker_transformer_make_excluding (
        transformer, (const ResinMemoryRange *) exclusions->data,
        exclusions->len);
    g_clear_object (&transformer);
    transformer = excluding_transformer;
  }

  if (cbt != NULL)
    g_object_set_data (G_OBJECT (transformer), "resinjs-transformer", cbt);

  if (transformer_callback_c != NULL || so.on_event != NULL ||
      cache_restore != NULL)
  {
    if (transformer == NULL)
      transformer = resin_stalker_transformer_make_default ();

    g_object_set_data_full (G_OBJECT (transformer), "anchor",
        resin_quick_follow_anchor_new (parent, args,
            RESIN_FUNCPTR_TO_POINTER (transformer_callback_c),
            RESIN_FUNCPTR_TO_POINTER (so.on_event), cache_restore),
        (GDestroyNotify) resin_quick_follow_anchor_free);
  }

  sink = resin_quick_event_sink_new (ctx, &so);

  if (thread_id == resin_process_get_current_thread_id ())
  {
    ResinQuickScope * scope = core->current_scope;

    scope->pending_stalker_level = 1;

    g_clear_object (&scope->pending_stalker_transformer);
    g_clear_object (&scope->pending_stalker_sink);
    scope->pending_stalker_transformer = transformer;
    scope->pending_stalker_sink = sink;
  }
  else
  {
    resin_stalker_follow (stalker, thread_id, transformer, sink);
    g_object_unref (sink);
    g_clear_object (&transformer);
  }

  return JS_UNDEFINED;
}

static gboolean
resin_quick_cache_regions_get (JSContext * ctx,
                             JSValue val,
                             ResinQuickCore * core,
                             GArray ** regions)
{
  GArray * result;
  JSValue element = JS_NULL;
  JSValue name_val = JS_NULL;
  guint n, i;

  if (!_resin_quick_array_get_length (ctx, val, core, &n))
    return FALSE;

  result = g_array_sized_new (FALSE, FALSE, sizeof (ResinStalkerCacheRegion), n);
  g_array_set_clear_func (result,
      (GDestroyNotify) resin_quick_cache_region_clear);

  for (i = 0; i != n; i++)
  {
    ResinStalkerCacheRegion region;
    const gchar * name;

    element = JS_GetPropertyUint32 (ctx, val, i);
    if (JS_IsException (element))
      goto propagate_exception;

    if (!_resin_quick_memory_range_get (ctx, element, core, &region.range))
      goto propagate_exception;

    name_val = JS_GetProperty (ctx, element, RESIN_QUICK_CORE_ATOM (core, name));
    if (JS_IsException (name_val))
      goto propagate_exception;
    if (!_resin_quick_string_get (ctx, name_val, &name))
      goto propagate_exception;
    region.name = g_strdup (name);
    JS_FreeCString (ctx, name);
    g_array_append_val (result, region);

    JS_FreeValue (ctx, name_val);
    name_val = JS_NULL;
    JS_FreeValue (ctx, element);
    element = JS_NULL;
  }

  *regions = result;
  return TRUE;

propagate_exception:
  {
    JS_FreeValue (ctx, name_val);
    JS_FreeValue (ctx, element);
    g_array_free (result, TRUE);

    return FALSE;
  }
}

static void
resin_quick_cache_region_clear (ResinStalkerCacheRegion * region)
{
  g_free ((gchar *) region->name);
}

static gboolean
resin_quick_transformer_declare_callouts (ResinQuickTransformer * self,
                                        JSContext * ctx,
                                        JSValue callouts,
                                        ResinQuickCore * core)
{
  guint n, i;

  if (!_resin_quick_array_get_length (ctx, callouts, core, &n))
    return FALSE;

  self->callouts = g_new (ResinQuickCallout, n);

  for (i = 0; i != n; i++)
  {
    ResinQuickCallout * callout = &self->callouts[i];

    callout->callback = JS_GetPropertyUint32 (ctx, callouts, i);
    if (JS_IsException (callout->callback))
      return FALSE;
    callout->data = JS_UNDEFINED;
    callout->parent = self->parent;

    self->n_callouts++;
  }

  return TRUE;
}

static ResinQuickFollowAnchor *
resin_quick_follow_anchor_new (ResinQuickStalker * parent,
                             ResinQuickArgs * args,
                             gconstpointer transform,
                             gconstpointer on_event,
                             gconstpointer restore)
{
  ResinQuickFollowAnchor * anchor;
  JSContext * ctx = args->ctx;
  int i;

  anchor = g_slice_new (ResinQuickFollowAnchor);

  anchor->arguments = JS_NewArray (ctx);
  for (i = 0; i != args->count; i++)
  {
    JS_SetPropertyUint32 (ctx, anchor->arguments, i,
        JS_DupValue (ctx, args->elements[i]));
  }

  anchor->cmodules = g_ptr_array_new_with_free_func (
      (GDestroyNotify) _resin_quick_cmodule_entry_unref);
  resin_quick_follow_anchor_hold_cmodule (anchor, parent->cmodule, transform);
  resin_quick_follow_anchor_hold_cmodule (anchor, parent->cmodule, on_event);
  resin_quick_follow_anchor_hold_cmodule (anchor, parent->cmodule, restore);

  anchor->core = parent->core;

  return anchor;
}

static void
resin_quick_follow_anchor_free (ResinQuickFollowAnchor * self)
{
  ResinQuickCore * core = self->core;
  ResinQuickScope scope;

  _resin_quick_scope_enter (&scope, core);

  g_ptr_array_unref (self->cmodules);
  JS_FreeValue (core->ctx, self->arguments);

  _resin_quick_scope_leave (&scope);

  g_slice_free (ResinQuickFollowAnchor, self);
}

static void
resin_quick_follow_anchor_hold_cmodule (ResinQuickFollowAnchor * self,
                                      ResinQuickCModule * cmodule,
                                      gconstpointer code)
{
  ResinQuickCModuleEntry * entry;

  entry = _resin_quick_cmodule_find_entry (cmodule, code);
  if (entry != NULL)
    g_ptr_array_add (self->cmodules, _resin_quick_cmodule_entry_ref (entry));
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_unfollow)
{
  ResinQuickStalker * parent;
  ResinStalker * stalker;
  ResinThreadId current_thread_id, thread_id;

  parent = resinjs_get_parent_module (core);
  stalker = _resin_quick_stalker_get (parent);

  current_thread_id = resin_process_get_current_thread_id ();

  thread_id = current_thread_id;
  if (!_resin_quick_args_parse (args, "|Z", &thread_id))
    return JS_EXCEPTION;

  if (thread_id == current_thread_id)
    parent->core->current_scope->pending_stalker_level--;
  else
    resin_stalker_unfollow (stalker, thread_id);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_invalidate)
{
  ResinQuickStalker * parent;
  ResinStalker * stalker;
  gconstpointer address;

  parent = resinjs_get_parent_module (core);
  stalker = _resin_quick_stalker_get (parent);

  if (args->count <= 1)
  {
    if (!_resin_quick_args_parse (args, "p", &address))
      return JS_EXCEPTION;

    resin_stalker_invalidate (stalker, address);
  }
  else
  {
    ResinThreadId thread_id;
    ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);

    if (!_resin_quick_args_parse (args, "Zp", &thread_id, &address))
      return JS_EXCEPTION;

    _resin_quick_scope_suspend (&scope);

    resin_stalker_invalidate_for_thread (stalker, thread_id, address);

    _resin_quick_scope_resume (&scope);
  }

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_add_call_probe)
{
  ResinProbeId id;
  ResinQuickStalker * parent;
  ResinStalker * stalker;
  gpointer target_address;
  JSValue callback_js;
  ResinCallProbeCallback callback_c;
  gpointer user_data;
  ResinQuickCallProbe * probe;

  parent = resinjs_get_parent_module (core);
  stalker = _resin_quick_stalker_get (parent);

  user_data = NULL;
  if (!_resin_quick_args_parse (args, "pF*|p", &target_address, &callback_js,
      &callback_c, &user_data))
    return JS_EXCEPTION;

  if (!JS_IsNull (callback_js))
  {
    probe = g_slice_new (ResinQuickCallProbe);
    probe->callback = JS_DupValue (ctx, callback_js);
    probe->parent = parent;

    id = resin_stalker_add_call_probe (stalker, target_address,
        (ResinCallProbeCallback) resin_quick_call_probe_on_fire, probe,
        (GDestroyNotify) resin_quick_call_probe_free);
  }
  else
  {
    id = resin_stalker_add_call_probe (stalker, target_address, callback_c,
        user_data, NULL);
  }

  return JS_NewInt32 (ctx, id);
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_remove_call_probe)
{
  ResinQuickStalker * parent;
  ResinProbeId id;

  parent = resinjs_get_parent_module (core);

  if (!_resin_quick_args_parse (args, "u", &id))
    return JS_EXCEPTION;

  resin_stalker_remove_call_probe (_resin_quick_stalker_get (parent), id);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_parse)
{
  JSValue result = JS_NULL;
  JSValue events_value;
  gboolean annotate, stringify;
  const ResinEvent * events;
  size_t size, count, row_index;
  const ResinEvent * ev;
  JSValue row = JS_NULL;

  if (!_resin_quick_args_parse (args, "Vtt", &events_value, &annotate,
      &stringify))
    return JS_EXCEPTION;

  events = (const ResinEvent *) JS_GetArrayBuffer (ctx, &size, events_value);
  if (events == NULL)
    return JS_EXCEPTION;

  if (size % sizeof (ResinEvent) != 0)
    goto invalid_buffer_shape;

  count = size / sizeof (ResinEvent);

  result = JS_NewArray (ctx);

  for (ev = events, row_index = 0; row_index != count; ev++, row_index++)
  {
    size_t column_index = 0;

    row = JS_NewArray (ctx);

#define RESIN_APPEND_VAL(v) \
    JS_DefinePropertyValueUint32 (ctx, row, (uint32_t) column_index++, v, \
        JS_PROP_C_W_E)
#define RESIN_APPEND_STR(s) \
    RESIN_APPEND_VAL (JS_NewString (ctx, s))
#define RESIN_APPEND_PTR(p) \
    RESIN_APPEND_VAL (resin_encode_pointer (ctx, p, stringify, core))
#define RESIN_APPEND_INT(v) \
    RESIN_APPEND_VAL (JS_NewInt32 (ctx, v))

    switch (ev->type)
    {
      case RESIN_CALL:
      {
        const ResinCallEvent * call = &ev->call;

        if (annotate)
          RESIN_APPEND_STR ("call");
        RESIN_APPEND_PTR (call->location);
        RESIN_APPEND_PTR (call->target);
        RESIN_APPEND_INT (call->depth);

        break;
      }
      case RESIN_RET:
      {
        const ResinRetEvent * ret = &ev->ret;

        if (annotate)
          RESIN_APPEND_STR ("ret");
        RESIN_APPEND_PTR (ret->location);
        RESIN_APPEND_PTR (ret->target);
        RESIN_APPEND_INT (ret->depth);

        break;
      }
      case RESIN_EXEC:
      {
        const ResinExecEvent * exec = &ev->exec;

        if (annotate)
          RESIN_APPEND_STR ("exec");
        RESIN_APPEND_PTR (exec->location);

        break;
      }
      case RESIN_BLOCK:
      {
        const ResinBlockEvent * block = &ev->block;

        if (annotate)
          RESIN_APPEND_STR ("block");
        RESIN_APPEND_PTR (block->start);
        RESIN_APPEND_PTR (block->end);

        break;
      }
      case RESIN_COMPILE:
      {
        const ResinCompileEvent * compile = &ev->compile;

        if (annotate)
          RESIN_APPEND_STR ("compile");
        RESIN_APPEND_PTR (compile->start);
        RESIN_APPEND_PTR (compile->end);

        break;
      }
      default:
        goto invalid_event_type;
    }

#undef RESIN_APPEND_VAL
#undef RESIN_APPEND_STR
#undef RESIN_APPEND_PTR
#undef RESIN_APPEND_INT

    JS_DefinePropertyValueUint32 (ctx, result, (uint32_t) row_index, row,
        JS_PROP_C_W_E);
  }

  return result;

invalid_buffer_shape:
  {
    _resin_quick_throw_literal (ctx, "invalid buffer shape");
    goto propagate_exception;
  }
invalid_event_type:
  {
    _resin_quick_throw_literal (ctx, "invalid event type");
    goto propagate_exception;
  }
propagate_exception:
  {
    JS_FreeValue (ctx, row);
    JS_FreeValue (ctx, result);

    return JS_EXCEPTION;
  }
}

static void
resin_quick_transformer_transform_block (ResinStalkerTransformer * transformer,
                                       ResinStalkerIterator * iterator,
                                       ResinStalkerOutput * output)
{
  ResinQuickTransformer * self = RESIN_QUICK_TRANSFORMER_CAST (transformer);
  ResinQuickStalker * parent = self->parent;
  gint saved_system_error;
  ResinQuickScope scope;
  ResinQuickDefaultIterator * default_iter = NULL;
  ResinQuickSpecialIterator * special_iter = NULL;
  JSValue iter_val;
  gboolean transform_failed;

  saved_system_error = resin_thread_get_system_error ();

  _resin_quick_scope_enter (&scope, parent->core);

  if (output->encoding == RESIN_INSTRUCTION_DEFAULT)
  {
    default_iter = resin_quick_stalker_obtain_default_iterator (parent);
    resin_quick_default_iterator_reset (default_iter, self, iterator, output);
    iter_val = default_iter->writer.wrapper;
  }
  else
  {
    special_iter = resin_quick_stalker_obtain_special_iterator (parent);
    resin_quick_special_iterator_reset (special_iter, self, iterator, output);
    iter_val = special_iter->writer.wrapper;
  }

  transform_failed = !_resin_quick_scope_call_void (&scope,
      self->callback, JS_UNDEFINED, 1, &iter_val);

  if (!transform_failed && self->cacheable &&
      !resin_quick_transformer_check_cacheable (self, iterator))
  {
    _resin_quick_scope_catch_and_emit (&scope);
    transform_failed = TRUE;
  }

  if (default_iter != NULL)
  {
    resin_quick_default_iterator_reset (default_iter, NULL, NULL, NULL);
    resin_quick_stalker_release_default_iterator (parent, default_iter);
  }
  else
  {
    resin_quick_special_iterator_reset (special_iter, NULL, NULL, NULL);
    resin_quick_stalker_release_special_iterator (parent, special_iter);
  }

  _resin_quick_scope_leave (&scope);

  if (transform_failed)
    resin_stalker_unfollow (parent->stalker,
        _resin_stalker_iterator_get_thread_id (iterator));

  resin_thread_set_system_error (saved_system_error);
}

static gboolean
resin_quick_transformer_check_cacheable (ResinQuickTransformer * self,
                                       ResinStalkerIterator * iterator)
{
  ResinAddress address;

  if (!_resin_stalker_iterator_find_uncacheable_address (iterator, &address))
    return TRUE;

  _resin_quick_throw (self->parent->core->ctx, "reference to 0x%"
      G_GINT64_MODIFIER "x would make this block uncacheable: declare a "
      "region covering it in cache.regions, or call "
      "iterator.markUncacheable() first", address);
  return FALSE;
}

static void
resin_quick_transformer_class_init (ResinQuickTransformerClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_quick_transformer_dispose;
}

static void
resin_quick_transformer_iface_init (gpointer g_iface,
                                  gpointer iface_data)
{
  ResinStalkerTransformerInterface * iface = g_iface;

  iface->transform_block = resin_quick_transformer_transform_block;
}

static void
resin_quick_transformer_init (ResinQuickTransformer * self)
{
  self->callout_data = g_ptr_array_new ();
}

static void
resin_quick_transformer_dispose (GObject * object)
{
  ResinQuickTransformer * self = RESIN_QUICK_TRANSFORMER_CAST (object);
  ResinQuickCore * core = self->parent->core;
  ResinQuickScope scope;
  guint i;

  _resin_quick_scope_enter (&scope, core);

  if (!JS_IsNull (self->callback))
  {
    JS_FreeValue (core->ctx, self->callback);
    self->callback = JS_NULL;
  }

  for (i = 0; i != self->n_callouts; i++)
    JS_FreeValue (core->ctx, self->callouts[i].callback);
  g_clear_pointer (&self->callouts, g_free);
  self->n_callouts = 0;

  JS_FreeValue (core->ctx, self->encode_data);
  self->encode_data = JS_UNDEFINED;
  JS_FreeValue (core->ctx, self->decode_data);
  self->decode_data = JS_UNDEFINED;

  if (self->callout_data != NULL)
  {
    g_ptr_array_foreach (self->callout_data,
        (GFunc) resin_quick_callout_data_free, core->ctx);
    g_clear_pointer (&self->callout_data, g_ptr_array_unref);
  }

  _resin_quick_scope_leave (&scope);

  G_OBJECT_CLASS (resin_quick_transformer_parent_class)->dispose (object);
}

static void
resin_quick_callout_data_free (JSValue * data,
                             JSContext * ctx)
{
  JS_FreeValue (ctx, *data);
  g_slice_free (JSValue, data);
}

static void
resin_quick_stalker_iterator_init (ResinQuickIterator * iter,
                                 ResinQuickStalker * parent)
{
  iter->handle = NULL;
  iter->transformer = NULL;
  iter->marked_uncacheable = FALSE;
  iter->instruction = NULL;

  iter->parent = parent;
}

static void
resin_quick_stalker_iterator_reset (ResinQuickIterator * self,
                                  ResinQuickTransformer * transformer,
                                  ResinStalkerIterator * handle)
{
  self->handle = handle;
  self->transformer = transformer;
  self->marked_uncacheable = FALSE;

  if (self->instruction != NULL)
  {
    self->instruction->insn = NULL;
    resin_quick_stalker_release_instruction (self->parent, self->instruction);
  }
  self->instruction = (handle != NULL)
      ? resin_quick_stalker_obtain_instruction (self->parent)
      : NULL;
}

static JSValue
resin_quick_stalker_iterator_get_memory_access (ResinQuickIterator * self,
                                              JSContext * ctx)
{
  switch (resin_stalker_iterator_get_memory_access (self->handle))
  {
    case RESIN_MEMORY_ACCESS_OPEN:
      return JS_NewString (ctx, "open");
    case RESIN_MEMORY_ACCESS_EXCLUSIVE:
      return JS_NewString (ctx, "exclusive");
    default:
      g_assert_not_reached ();
  }

  return JS_NULL;
}

static JSValue
resin_quick_stalker_iterator_next (ResinQuickIterator * self,
                                 JSContext * ctx)
{
  if (resin_stalker_iterator_next (self->handle, &self->instruction->insn))
    return JS_DupValue (ctx, self->instruction->wrapper);

  return JS_NULL;
}

static JSValue
resin_quick_stalker_iterator_keep (ResinQuickIterator * self,
                                 JSContext * ctx)
{
  resin_stalker_iterator_keep (self->handle);

  return JS_UNDEFINED;
}

static JSValue
resin_quick_stalker_iterator_put_callout (ResinQuickIterator * self,
                                        JSContext * ctx,
                                        ResinQuickArgs * args)
{
  JSValue callback_js;
  ResinStalkerCallout callback_c;
  JSValue data;
  gpointer user_data;

  data = JS_UNDEFINED;
  if (!_resin_quick_args_parse (args, "F*|V", &callback_js, &callback_c, &data))
    return JS_EXCEPTION;

  if (!JS_IsNull (callback_js))
  {
    ResinQuickCallout * callout;
    guint index;

    if (!self->marked_uncacheable &&
        resin_quick_stalker_iterator_find_declared_callout (self, ctx,
            callback_js, &index))
    {
      if (!JS_IsUndefined (data))
      {
        return resin_quick_stalker_iterator_put_callout_site (self, ctx, index,
            data);
      }

      resin_stalker_iterator_put_callout (self->handle,
          resin_quick_declared_callout_on_invoke, GSIZE_TO_POINTER (index),
          NULL);
      return JS_UNDEFINED;
    }

    if (self->transformer->cacheable && !self->marked_uncacheable)
    {
      return _resin_quick_throw_literal (ctx, "undeclared callout would make "
          "this block uncacheable: declare it in cache.callouts, or call "
          "iterator.markUncacheable() first");
    }

    callout = g_slice_new (ResinQuickCallout);
    callout->callback = JS_DupValue (ctx, callback_js);
    callout->data = JS_DupValue (ctx, data);
    callout->parent = self->parent;

    resin_stalker_iterator_put_callout (self->handle,
        (ResinStalkerCallout) resin_quick_callout_on_invoke, callout,
        (GDestroyNotify) resin_quick_callout_free);
  }
  else
  {
    user_data = NULL;
    if (!JS_IsUndefined (data) &&
        !_resin_quick_native_pointer_get (ctx, data, self->parent->core,
            &user_data))
      return JS_EXCEPTION;

    resin_stalker_iterator_put_callout (self->handle, callback_c, user_data,
        NULL);
  }

  return JS_UNDEFINED;
}

static gboolean
resin_quick_stalker_iterator_find_declared_callout (ResinQuickIterator * self,
                                                  JSContext * ctx,
                                                  JSValue callback,
                                                  guint * index)
{
  ResinQuickTransformer * transformer = self->transformer;
  guint i;

  for (i = 0; i != transformer->n_callouts; i++)
  {
    if (JS_StrictEq (ctx, transformer->callouts[i].callback, callback))
    {
      *index = i;
      return TRUE;
    }
  }

  return FALSE;
}

static JSValue
resin_quick_stalker_iterator_put_callout_site (ResinQuickIterator * self,
                                             JSContext * ctx,
                                             guint index,
                                             JSValue data)
{
  ResinQuickCore * core = self->parent->core;
  JSValue encoded, text_value, pointers;
  const char * text;
  size_t text_size;
  guint n_pointers, i;
  ResinQuickCalloutSite * site;

  encoded = JS_Call (ctx, self->transformer->encode_data, JS_UNDEFINED, 1,
      &data);
  if (JS_IsException (encoded))
    return JS_EXCEPTION;
  text_value = JS_GetPropertyUint32 (ctx, encoded, 0);
  pointers = JS_GetPropertyUint32 (ctx, encoded, 1);
  JS_FreeValue (ctx, encoded);

  text = JS_ToCStringLen (ctx, &text_size, text_value);
  JS_FreeValue (ctx, text_value);
  _resin_quick_array_get_length (ctx, pointers, core, &n_pointers);

  site = _resin_stalker_iterator_reserve_data (self->handle,
      resin_quick_callout_site_measure (n_pointers, text_size));
  if (site == NULL)
  {
    JS_FreeCString (ctx, text);
    JS_FreeValue (ctx, pointers);
    return _resin_quick_throw (ctx, "callout data takes %" G_GSIZE_FORMAT
        " bytes, but the callouts of one instruction can carry at most %u "
        "bytes in total", resin_quick_callout_site_measure (n_pointers,
          text_size), RESIN_STALKER_INSTRUCTION_DATA_CAPACITY);
  }

  site->callout_index = index;
  site->n_pointers = n_pointers;
  site->text_size = text_size;
  memcpy (site->pointers + n_pointers, text, text_size);
  JS_FreeCString (ctx, text);

  for (i = 0; i != n_pointers; i++)
  {
    JSValue element;
    gboolean valid;

    element = JS_GetPropertyUint32 (ctx, pointers, i);
    valid = _resin_quick_native_pointer_get (ctx, element, core,
        (gpointer *) &site->pointers[i]);
    JS_FreeValue (ctx, element);
    if (!valid)
      goto propagate_exception;

    if (!_resin_stalker_iterator_note_address (self->handle,
        &site->pointers[i]))
    {
      _resin_quick_throw (ctx, "pointer 0x%" G_GINT64_MODIFIER "x in callout "
          "data would make this block uncacheable: declare a region covering "
          "it in cache.regions, or call iterator.markUncacheable() first",
          RESIN_ADDRESS (site->pointers[i]));
      goto propagate_exception;
    }
  }

  JS_FreeValue (ctx, pointers);

  resin_stalker_iterator_put_callout (self->handle,
      (ResinStalkerCallout) resin_quick_callout_site_on_invoke, site, NULL);

  return JS_UNDEFINED;

propagate_exception:
  {
    JS_FreeValue (ctx, pointers);
    return JS_EXCEPTION;
  }
}

static gsize
resin_quick_callout_site_measure (guint n_pointers,
                                gsize text_size)
{
  return RESIN_ALIGN_SIZE (G_STRUCT_OFFSET (ResinQuickCalloutSite, pointers) +
      (n_pointers * sizeof (gpointer)) + text_size, 8);
}

static JSValue
resin_quick_stalker_iterator_get_user_data_reg (ResinQuickIterator * self,
                                              JSContext * ctx)
{
  ResinCpuReg reg;

  reg = resin_stalker_iterator_get_user_data_reg (self->handle);

  return JS_NewString (ctx, cs_reg_name (
      resin_stalker_iterator_get_capstone (self->handle), reg));
}

static JSValue
resin_quick_stalker_iterator_release_user_data_reg (ResinQuickIterator * self,
                                                  JSContext * ctx)
{
  resin_stalker_iterator_release_user_data_reg (self->handle);

  return JS_UNDEFINED;
}

static JSValue
resin_quick_stalker_iterator_put_chaining_jump (ResinQuickIterator * self,
                                              JSContext * ctx,
                                              ResinQuickArgs * args)
{
  gpointer target;

  if (!_resin_quick_args_parse (args, "p", &target))
    return JS_EXCEPTION;

  resin_stalker_iterator_put_chaining_jump (self->handle, target);

  return JS_UNDEFINED;
}

static JSValue
resin_quick_stalker_iterator_put_chaining_return (ResinQuickIterator * self,
                                                JSContext * ctx)
{
  resin_stalker_iterator_put_chaining_return (self->handle);

  return JS_UNDEFINED;
}

static JSValue
resin_quick_stalker_iterator_mark_uncacheable (ResinQuickIterator * self,
                                             JSContext * ctx)
{
  resin_stalker_iterator_mark_uncacheable (self->handle);
  self->marked_uncacheable = TRUE;

  return JS_UNDEFINED;
}

static JSValue
resin_quick_default_iterator_new (ResinQuickStalker * parent,
                                ResinQuickDefaultIterator ** iterator)
{
  JSValue wrapper;
  JSContext * ctx = parent->core->ctx;
  ResinQuickDefaultIterator * iter;
  ResinQuickDefaultWriter * writer;

  wrapper = JS_NewObjectClass (ctx, parent->default_iterator_class);

  iter = g_slice_new (ResinQuickDefaultIterator);

  writer = &iter->writer;
  _resin_quick_default_writer_init (writer, ctx, parent->writer);
  writer->wrapper = wrapper;

  resin_quick_stalker_iterator_init (&iter->iterator, parent);

  JS_SetOpaque (wrapper, iter);

  *iterator = iter;

  return wrapper;
}

static void
resin_quick_default_iterator_release (ResinQuickDefaultIterator * self)
{
  JS_FreeValue (self->writer.ctx, self->writer.wrapper);
}

static void
resin_quick_default_iterator_reset (ResinQuickDefaultIterator * self,
                                  ResinQuickTransformer * transformer,
                                  ResinStalkerIterator * handle,
                                  ResinStalkerOutput * output)
{
  _resin_quick_default_writer_reset (&self->writer,
      (output != NULL) ? output->writer.instance : NULL);
  resin_quick_stalker_iterator_reset (&self->iterator, transformer, handle);
}

static gboolean
resin_quick_default_iterator_get (JSContext * ctx,
                                JSValueConst val,
                                ResinQuickCore * core,
                                ResinQuickDefaultIterator ** iterator)
{
  ResinQuickDefaultIterator * it;

  if (!_resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->default_iterator_class, core,
      (gpointer *) &it))
    return FALSE;

  if (it->iterator.handle == NULL)
  {
    _resin_quick_throw_literal (ctx, "invalid operation");
    return FALSE;
  }

  *iterator = it;
  return TRUE;
}

RESINJS_DEFINE_FINALIZER (resinjs_default_iterator_finalize)
{
  ResinQuickDefaultIterator * it;

  it = JS_GetOpaque (val,
      resinjs_get_parent_module (core)->default_iterator_class);
  if (it == NULL)
    return;

  _resin_quick_default_writer_finalize (&it->writer);

  g_slice_free (ResinQuickDefaultIterator, it);
}

RESINJS_DEFINE_GETTER (resinjs_default_iterator_get_memory_access)
{
  ResinQuickDefaultIterator * self;

  if (!resin_quick_default_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_get_memory_access (&self->iterator, ctx);
}

RESINJS_DEFINE_FUNCTION (resinjs_default_iterator_next)
{
  ResinQuickDefaultIterator * self;

  if (!resin_quick_default_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_next (&self->iterator, ctx);
}

RESINJS_DEFINE_FUNCTION (resinjs_default_iterator_keep)
{
  ResinQuickDefaultIterator * self;

  if (!resin_quick_default_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_keep (&self->iterator, ctx);
}

RESINJS_DEFINE_FUNCTION (resinjs_default_iterator_put_callout)
{
  ResinQuickDefaultIterator * self;

  if (!resin_quick_default_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_put_callout (&self->iterator, ctx, args);
}

RESINJS_DEFINE_FUNCTION (resinjs_default_iterator_put_chaining_jump)
{
  ResinQuickDefaultIterator * self;

  if (!resin_quick_default_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_put_chaining_jump (&self->iterator, ctx,
      args);
}

RESINJS_DEFINE_FUNCTION (resinjs_default_iterator_put_chaining_return)
{
  ResinQuickDefaultIterator * self;

  if (!resin_quick_default_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_put_chaining_return (&self->iterator, ctx);
}

RESINJS_DEFINE_FUNCTION (resinjs_default_iterator_get_user_data_reg)
{
  ResinQuickDefaultIterator * self;

  if (!resin_quick_default_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_get_user_data_reg (&self->iterator, ctx);
}

RESINJS_DEFINE_FUNCTION (resinjs_default_iterator_release_user_data_reg)
{
  ResinQuickDefaultIterator * self;

  if (!resin_quick_default_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_release_user_data_reg (&self->iterator,
      ctx);
}

RESINJS_DEFINE_FUNCTION (resinjs_default_iterator_mark_uncacheable)
{
  ResinQuickDefaultIterator * self;

  if (!resin_quick_default_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_mark_uncacheable (&self->iterator, ctx);
}

static JSValue
resin_quick_special_iterator_new (ResinQuickStalker * parent,
                                ResinQuickSpecialIterator ** iterator)
{
  JSValue wrapper;
  JSContext * ctx = parent->core->ctx;
  ResinQuickSpecialIterator * iter;
  ResinQuickSpecialWriter * writer;

  wrapper = JS_NewObjectClass (ctx, parent->special_iterator_class);

  iter = g_slice_new (ResinQuickSpecialIterator);

  writer = &iter->writer;
  _resin_quick_special_writer_init (writer, ctx, parent->writer);
  writer->wrapper = wrapper;

  resin_quick_stalker_iterator_init (&iter->iterator, parent);

  JS_SetOpaque (wrapper, iter);

  *iterator = iter;

  return wrapper;
}

static void
resin_quick_special_iterator_release (ResinQuickSpecialIterator * self)
{
  JS_FreeValue (self->writer.ctx, self->writer.wrapper);
}

static void
resin_quick_special_iterator_reset (ResinQuickSpecialIterator * self,
                                  ResinQuickTransformer * transformer,
                                  ResinStalkerIterator * handle,
                                  ResinStalkerOutput * output)
{
  _resin_quick_special_writer_reset (&self->writer,
      (output != NULL) ? output->writer.instance : NULL);
  resin_quick_stalker_iterator_reset (&self->iterator, transformer, handle);
}

static gboolean
resin_quick_special_iterator_get (JSContext * ctx,
                                JSValueConst val,
                                ResinQuickCore * core,
                                ResinQuickSpecialIterator ** iterator)
{
  ResinQuickSpecialIterator * it;

  if (!_resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->special_iterator_class, core,
      (gpointer *) &it))
    return FALSE;

  if (it->iterator.handle == NULL)
  {
    _resin_quick_throw_literal (ctx, "invalid operation");
    return FALSE;
  }

  *iterator = it;
  return TRUE;
}

RESINJS_DEFINE_FINALIZER (resinjs_special_iterator_finalize)
{
  ResinQuickSpecialIterator * it;

  it = JS_GetOpaque (val,
      resinjs_get_parent_module (core)->special_iterator_class);
  if (it == NULL)
    return;

  _resin_quick_special_writer_finalize (&it->writer);

  g_slice_free (ResinQuickSpecialIterator, it);
}

RESINJS_DEFINE_GETTER (resinjs_special_iterator_get_memory_access)
{
  ResinQuickSpecialIterator * self;

  if (!resin_quick_special_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_get_memory_access (&self->iterator, ctx);
}

RESINJS_DEFINE_FUNCTION (resinjs_special_iterator_next)
{
  ResinQuickSpecialIterator * self;

  if (!resin_quick_special_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_next (&self->iterator, ctx);
}

RESINJS_DEFINE_FUNCTION (resinjs_special_iterator_keep)
{
  ResinQuickSpecialIterator * self;

  if (!resin_quick_special_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_keep (&self->iterator, ctx);
}

RESINJS_DEFINE_FUNCTION (resinjs_special_iterator_put_callout)
{
  ResinQuickSpecialIterator * self;

  if (!resin_quick_special_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_put_callout (&self->iterator, ctx, args);
}

RESINJS_DEFINE_FUNCTION (resinjs_special_iterator_put_chaining_jump)
{
  ResinQuickSpecialIterator * self;

  if (!resin_quick_special_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_put_chaining_jump (&self->iterator, ctx,
      args);
}

RESINJS_DEFINE_FUNCTION (resinjs_special_iterator_put_chaining_return)
{
  ResinQuickSpecialIterator * self;

  if (!resin_quick_special_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_put_chaining_return (&self->iterator, ctx);
}

RESINJS_DEFINE_FUNCTION (resinjs_special_iterator_get_user_data_reg)
{
  ResinQuickSpecialIterator * self;

  if (!resin_quick_special_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_get_user_data_reg (&self->iterator, ctx);
}

RESINJS_DEFINE_FUNCTION (resinjs_special_iterator_release_user_data_reg)
{
  ResinQuickSpecialIterator * self;

  if (!resin_quick_special_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_release_user_data_reg (&self->iterator,
      ctx);
}

RESINJS_DEFINE_FUNCTION (resinjs_special_iterator_mark_uncacheable)
{
  ResinQuickSpecialIterator * self;

  if (!resin_quick_special_iterator_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return resin_quick_stalker_iterator_mark_uncacheable (&self->iterator, ctx);
}

static void
resin_quick_callout_free (ResinQuickCallout * callout)
{
  ResinQuickCore * core = callout->parent->core;
  ResinQuickScope scope;

  _resin_quick_scope_enter (&scope, core);

  JS_FreeValue (core->ctx, callout->callback);
  JS_FreeValue (core->ctx, callout->data);

  _resin_quick_scope_leave (&scope);

  g_slice_free (ResinQuickCallout, callout);
}

static void
resin_quick_declared_callout_on_invoke (ResinCpuContext * cpu_context,
                                      gpointer index)
{
  ResinQuickTransformer * transformer = resin_quick_transformer_get_current ();

  resin_quick_callout_invoke (&transformer->callouts[GPOINTER_TO_SIZE (index)],
      cpu_context, transformer, NULL);
}

static void
resin_quick_callout_site_on_invoke (ResinCpuContext * cpu_context,
                                  ResinQuickCalloutSite * site)
{
  ResinQuickTransformer * transformer = resin_quick_transformer_get_current ();

  resin_quick_callout_invoke (&transformer->callouts[site->callout_index],
      cpu_context, transformer, site);
}

static void
resin_quick_callout_on_invoke (ResinCpuContext * cpu_context,
                             ResinQuickCallout * self)
{
  resin_quick_callout_invoke (self, cpu_context, NULL, NULL);
}

static void
resin_quick_callout_invoke (ResinQuickCallout * self,
                          ResinCpuContext * cpu_context,
                          ResinQuickTransformer * transformer,
                          ResinQuickCalloutSite * site)
{
  ResinQuickStalker * parent = self->parent;
  gint saved_system_error;
  ResinQuickScope scope;
  ResinQuickCpuContext * cpu_context_value;
  JSValue argv[2];

  saved_system_error = resin_thread_get_system_error ();

  _resin_quick_scope_enter (&scope, parent->core);

  cpu_context_value = resin_quick_stalker_obtain_cpu_context (parent);
  _resin_quick_cpu_context_reset (cpu_context_value, cpu_context,
      RESIN_CPU_CONTEXT_READWRITE);

  argv[0] = cpu_context_value->wrapper;
  argv[1] = (site != NULL)
      ? resin_quick_callout_site_get_data (site, transformer, &scope)
      : self->data;

  _resin_quick_scope_call_void (&scope, self->callback, JS_UNDEFINED,
      G_N_ELEMENTS (argv), argv);

  _resin_quick_cpu_context_reset (cpu_context_value, NULL,
      RESIN_CPU_CONTEXT_READWRITE);
  resin_quick_stalker_release_cpu_context (parent, cpu_context_value);

  _resin_quick_scope_leave (&scope);

  resin_thread_set_system_error (saved_system_error);
}

static JSValue
resin_quick_callout_site_get_data (ResinQuickCalloutSite * self,
                                 ResinQuickTransformer * transformer,
                                 ResinQuickScope * scope)
{
  ResinQuickCore * core = transformer->parent->core;
  JSContext * ctx = core->ctx;
  ResinQuickTransformer * owner;
  JSValue argv[2];
  guint i;

  if (self->data != NULL)
    return *self->data;

  argv[0] = JS_NewStringLen (ctx,
      (const char *) (self->pointers + self->n_pointers), self->text_size);
  argv[1] = JS_NewArray (ctx);
  for (i = 0; i != self->n_pointers; i++)
  {
    JS_DefinePropertyValueUint32 (ctx, argv[1], i,
        _resin_quick_native_pointer_new (ctx, (gpointer) self->pointers[i],
            core),
        JS_PROP_C_W_E);
  }

  self->data = g_slice_new (JSValue);
  *self->data = _resin_quick_scope_call (scope, transformer->decode_data,
      JS_UNDEFINED, G_N_ELEMENTS (argv), argv);
  owner = g_object_get_data (
      G_OBJECT (_resin_stalker_get_current_store_transformer ()),
      "resinjs-transformer");
  g_ptr_array_add (owner->callout_data, self->data);

  JS_FreeValue (ctx, argv[1]);
  JS_FreeValue (ctx, argv[0]);

  return *self->data;
}

static ResinQuickTransformer *
resin_quick_transformer_get_current (void)
{
  return g_object_get_data (G_OBJECT (_resin_stalker_get_current_transformer ()),
      "resinjs-transformer");
}

static void
resin_quick_call_probe_free (ResinQuickCallProbe * probe)
{
  ResinQuickCore * core = probe->parent->core;
  ResinQuickScope scope;

  _resin_quick_scope_enter (&scope, core);

  JS_FreeValue (core->ctx, probe->callback);

  _resin_quick_scope_leave (&scope);

  g_slice_free (ResinQuickCallProbe, probe);
}

static void
resin_quick_call_probe_on_fire (ResinCallDetails * details,
                              ResinQuickCallProbe * self)
{
  ResinQuickStalker * parent = self->parent;
  gint saved_system_error;
  ResinQuickScope scope;
  ResinQuickProbeArgs * args;

  saved_system_error = resin_thread_get_system_error ();

  _resin_quick_scope_enter (&scope, parent->core);

  args = resin_quick_stalker_obtain_probe_args (parent);
  resin_quick_probe_args_reset (args, details);

  _resin_quick_scope_call_void (&scope, self->callback, JS_UNDEFINED,
      1, &args->wrapper);

  resin_quick_probe_args_reset (args, NULL);
  resin_quick_stalker_release_probe_args (parent, args);

  _resin_quick_scope_leave (&scope);

  resin_thread_set_system_error (saved_system_error);
}

static JSValue
resin_quick_probe_args_new (ResinQuickStalker * parent,
                          ResinQuickProbeArgs ** probe_args)
{
  JSValue wrapper;
  JSContext * ctx = parent->core->ctx;
  ResinQuickProbeArgs * args;

  wrapper = JS_NewObjectClass (ctx, parent->probe_args_class);

  args = g_slice_new (ResinQuickProbeArgs);
  args->wrapper = wrapper;
  args->call = NULL;

  JS_SetOpaque (wrapper, args);

  *probe_args = args;

  return wrapper;
}

static void
resin_quick_probe_args_reset (ResinQuickProbeArgs * self,
                            ResinCallDetails * call)
{
  self->call = call;
}

static gboolean
resin_quick_probe_args_get (JSContext * ctx,
                          JSValueConst val,
                          ResinQuickCore * core,
                          ResinQuickProbeArgs ** probe_args)
{
  ResinQuickProbeArgs * args;

  if (!_resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->probe_args_class, core,
      (gpointer *) &args))
    return FALSE;

  if (args->call == NULL)
  {
    _resin_quick_throw_literal (ctx, "invalid operation");
    return FALSE;
  }

  *probe_args = args;
  return TRUE;
}

RESINJS_DEFINE_FINALIZER (resinjs_probe_args_finalize)
{
  ResinQuickProbeArgs * a;

  a = JS_GetOpaque (val, resinjs_get_parent_module (core)->probe_args_class);
  if (a == NULL)
    return;

  g_slice_free (ResinQuickProbeArgs, a);
}

static JSValue
resinjs_probe_args_get_property (JSContext * ctx,
                               JSValueConst obj,
                               JSAtom atom,
                               JSValueConst receiver)
{
  JSValue result;
  const char * prop_name;

  prop_name = JS_AtomToCString (ctx, atom);

  if (strcmp (prop_name, "toJSON") == 0)
  {
    result = JS_NewString (ctx, "probe-args");
  }
  else
  {
    ResinQuickCore * core;
    ResinQuickProbeArgs * self;
    guint64 n;
    const gchar * end;

    core = JS_GetContextOpaque (ctx);

    if (!resin_quick_probe_args_get (ctx, receiver, core, &self))
      goto propagate_exception;

    n = g_ascii_strtoull (prop_name, (gchar **) &end, 10);
    if (end != prop_name + strlen (prop_name))
      goto invalid_array_index;

    result = _resin_quick_native_pointer_new (ctx,
        resin_cpu_context_get_nth_argument (self->call->cpu_context, n), core);
  }

  JS_FreeCString (ctx, prop_name);

  return result;

invalid_array_index:
  {
    JS_ThrowRangeError (ctx, "invalid array index");
    goto propagate_exception;
  }
propagate_exception:
  {
    JS_FreeCString (ctx, prop_name);

    return JS_EXCEPTION;
  }
}

static int
resinjs_probe_args_set_property (JSContext * ctx,
                               JSValueConst obj,
                               JSAtom atom,
                               JSValueConst value,
                               JSValueConst receiver,
                               int flags)
{
  const char * prop_name;
  ResinQuickCore * core;
  ResinQuickProbeArgs * self;
  guint64 n;
  const gchar * end;
  gpointer v;

  prop_name = JS_AtomToCString (ctx, atom);

  core = JS_GetContextOpaque (ctx);

  if (!resin_quick_probe_args_get (ctx, receiver, core, &self))
    goto propagate_exception;

  n = g_ascii_strtoull (prop_name, (gchar **) &end, 10);
  if (end != prop_name + strlen (prop_name))
    goto invalid_array_index;

  if (!_resin_quick_native_pointer_get (ctx, value, core, &v))
    goto propagate_exception;

  resin_cpu_context_replace_nth_argument (self->call->cpu_context, n, v);

  JS_FreeCString (ctx, prop_name);

  return TRUE;

invalid_array_index:
  {
    JS_ThrowRangeError (ctx, "invalid array index");
    goto propagate_exception;
  }
propagate_exception:
  {
    JS_FreeCString (ctx, prop_name);

    return -1;
  }
}

static ResinQuickDefaultIterator *
resin_quick_stalker_obtain_default_iterator (ResinQuickStalker * self)
{
  ResinQuickDefaultIterator * iterator;

  if (!self->cached_default_iterator_in_use)
  {
    iterator = self->cached_default_iterator;
    self->cached_default_iterator_in_use = TRUE;
  }
  else
  {
    resin_quick_default_iterator_new (self, &iterator);
  }

  return iterator;
}

static void
resin_quick_stalker_release_default_iterator (ResinQuickStalker * self,
                                            ResinQuickDefaultIterator * iterator)
{
  if (iterator == self->cached_default_iterator)
  {
    self->cached_default_iterator_in_use = FALSE;
  }
  else
  {
    resin_quick_default_iterator_release (iterator);
  }
}

static ResinQuickSpecialIterator *
resin_quick_stalker_obtain_special_iterator (ResinQuickStalker * self)
{
  ResinQuickSpecialIterator * iterator;

  if (!self->cached_special_iterator_in_use)
  {
    iterator = self->cached_special_iterator;
    self->cached_special_iterator_in_use = TRUE;
  }
  else
  {
    resin_quick_special_iterator_new (self, &iterator);
  }

  return iterator;
}

static void
resin_quick_stalker_release_special_iterator (ResinQuickStalker * self,
                                            ResinQuickSpecialIterator * iterator)
{
  if (iterator == self->cached_special_iterator)
  {
    self->cached_special_iterator_in_use = FALSE;
  }
  else
  {
    resin_quick_special_iterator_release (iterator);
  }
}

static ResinQuickInstructionValue *
resin_quick_stalker_obtain_instruction (ResinQuickStalker * self)
{
  ResinQuickInstructionValue * value;

  if (!self->cached_instruction_in_use)
  {
    value = self->cached_instruction;
    self->cached_instruction_in_use = TRUE;
  }
  else
  {
    _resin_quick_instruction_new (self->core->ctx, NULL, TRUE, NULL, 0,
        self->instruction, &value);
  }

  return value;
}

static void
resin_quick_stalker_release_instruction (ResinQuickStalker * self,
                                       ResinQuickInstructionValue * value)
{
  if (value == self->cached_instruction)
  {
    self->cached_instruction_in_use = FALSE;
  }
  else
  {
    JS_FreeValue (self->core->ctx, value->wrapper);
  }
}

static ResinQuickCpuContext *
resin_quick_stalker_obtain_cpu_context (ResinQuickStalker * self)
{
  ResinQuickCpuContext * cpu_context;

  if (!self->cached_cpu_context_in_use)
  {
    cpu_context = self->cached_cpu_context;
    self->cached_cpu_context_in_use = TRUE;
  }
  else
  {
    ResinQuickCore * core = self->core;

    _resin_quick_cpu_context_new (core->ctx, NULL, RESIN_CPU_CONTEXT_READWRITE,
        core, &cpu_context);
  }

  return cpu_context;
}

static void
resin_quick_stalker_release_cpu_context (ResinQuickStalker * self,
                                       ResinQuickCpuContext * cpu_context)
{
  if (cpu_context == self->cached_cpu_context)
  {
    self->cached_cpu_context_in_use = FALSE;
  }
  else
  {
    JS_FreeValue (self->core->ctx, cpu_context->wrapper);
  }
}

static ResinQuickProbeArgs *
resin_quick_stalker_obtain_probe_args (ResinQuickStalker * self)
{
  ResinQuickProbeArgs * args;

  if (!self->cached_probe_args_in_use)
  {
    args = self->cached_probe_args;
    self->cached_probe_args_in_use = TRUE;
  }
  else
  {
    resin_quick_probe_args_new (self, &args);
  }

  return args;
}

static void
resin_quick_stalker_release_probe_args (ResinQuickStalker * self,
                                      ResinQuickProbeArgs * args)
{
  if (args == self->cached_probe_args)
    self->cached_probe_args_in_use = FALSE;
  else
    JS_FreeValue (self->core->ctx, args->wrapper);
}

static JSValue
resin_encode_pointer (JSContext * ctx,
                    gpointer value,
                    gboolean stringify,
                    ResinQuickCore * core)
{
  if (stringify)
  {
    gchar str[32];

    g_sprintf (str, "0x%" G_GSIZE_MODIFIER "x", GPOINTER_TO_SIZE (value));

    return JS_NewString (ctx, str);
  }
  else
  {
    return _resin_quick_native_pointer_new (ctx, value, core);
  }
}
