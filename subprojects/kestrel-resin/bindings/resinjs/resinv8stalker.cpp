/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8stalker.h"

#include "resinv8eventsink.h"
#include "resinv8macros.h"
#include "resinv8scope.h"

#include <glib/gprintf.h>
#include <resin/resinstalker-priv.h>

#define RESINJS_MODULE_NAME Stalker

#define RESIN_V8_TYPE_CALLBACK_TRANSFORMER \
    (resin_v8_callback_transformer_get_type ())
#define RESIN_V8_CALLBACK_TRANSFORMER_CAST(obj) \
    ((ResinV8CallbackTransformer *) (obj))

using namespace v8;

struct ResinV8FollowAnchor
{
  Global<Array> * arguments;
  GPtrArray * cmodules;

  ResinV8Core * core;
};

struct ResinV8Callout
{
  Global<Function> * callback;
  Global<Value> * data;

  ResinV8Stalker * module;
};

struct ResinV8CalloutSite
{
  Global<Value> * data;
  guint32 callout_index;
  guint32 n_pointers;
  guint32 text_size;
  gconstpointer pointers[];
};

struct ResinV8CallbackTransformer
{
  GObject parent;

  Global<Function> * callback;
  gboolean cacheable;
  ResinV8Callout * callouts;
  guint n_callouts;
  Global<Function> * encode_data;
  Global<Function> * decode_data;
  GPtrArray * callout_data;

  ResinV8Stalker * module;
};

struct ResinV8CallbackTransformerClass
{
  GObjectClass parent_class;
};

struct ResinV8StalkerIterator
{
  ResinStalkerIterator * handle;
  ResinV8CallbackTransformer * transformer;
  gboolean marked_uncacheable;
  ResinV8InstructionValue * instruction;

  ResinV8Stalker * module;
};

struct ResinV8StalkerDefaultIterator
{
  ResinV8DefaultWriter parent;
  ResinV8StalkerIterator iterator;
};

struct ResinV8StalkerSpecialIterator
{
  ResinV8SpecialWriter parent;
  ResinV8StalkerIterator iterator;
};

struct ResinV8CallProbe
{
  Global<Function> * callback;

  ResinV8Stalker * module;
};

static gboolean resin_v8_stalker_on_flush_timer_tick (ResinV8Stalker * self);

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
static GArray * resin_v8_cache_regions_get (Local<Object> value,
    ResinV8Core * core);
static void resin_v8_cache_region_clear (ResinStalkerCacheRegion * region);
static gboolean resin_v8_callback_transformer_declare_callouts (
    ResinV8CallbackTransformer * self, Local<Array> callouts, ResinV8Core * core);
static ResinV8FollowAnchor * resin_v8_follow_anchor_new (ResinV8Stalker * module,
    const ResinV8Args * args, gconstpointer transform, gconstpointer on_event,
    gconstpointer restore);
static void resin_v8_follow_anchor_free (ResinV8FollowAnchor * self);
static void resin_v8_follow_anchor_hold_cmodule (ResinV8FollowAnchor * self,
    ResinV8CModule * cmodule, gconstpointer code);
RESINJS_DECLARE_FUNCTION (resinjs_stalker_unfollow)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_invalidate)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_add_call_probe)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_remove_call_probe)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_parse)

static gboolean resin_v8_callback_transformer_check_cacheable (
    ResinV8CallbackTransformer * self, ResinStalkerIterator * iterator);
static void resin_v8_callback_transformer_iface_init (gpointer g_iface,
    gpointer iface_data);
static void resin_v8_callback_transformer_dispose (GObject * object);
static void resin_v8_callout_data_free (Global<Value> * data);
G_DEFINE_TYPE_EXTENDED (ResinV8CallbackTransformer,
                        resin_v8_callback_transformer,
                        G_TYPE_OBJECT,
                        0,
                        G_IMPLEMENT_INTERFACE (RESIN_TYPE_STALKER_TRANSFORMER,
                            resin_v8_callback_transformer_iface_init))

static gboolean resin_v8_stalker_iterator_find_declared_callout (
    ResinV8StalkerIterator * self, Local<Function> callback, Isolate * isolate,
    guint * index);
static void resin_v8_stalker_iterator_put_callout_site (
    ResinV8StalkerIterator * self, guint index, Local<Value> data,
    Isolate * isolate);
static gsize resin_v8_callout_site_measure (guint n_pointers, gsize text_size);

static ResinV8StalkerDefaultIterator *
    resin_v8_stalker_default_iterator_new_persistent (ResinV8Stalker * parent);
static void resin_v8_stalker_default_iterator_release_persistent (
    ResinV8StalkerDefaultIterator * self);
static void resin_v8_stalker_default_iterator_on_weak_notify (
    const WeakCallbackInfo<ResinV8StalkerDefaultIterator> & info);
static void resin_v8_stalker_default_iterator_free (
    ResinV8StalkerDefaultIterator * self);
static void resin_v8_stalker_default_iterator_reset (
    ResinV8StalkerDefaultIterator * self, ResinV8CallbackTransformer * transformer,
    ResinStalkerIterator * handle, ResinStalkerOutput * output);
RESINJS_DECLARE_GETTER (resinjs_stalker_default_iterator_get_memory_access)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_default_iterator_next)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_default_iterator_keep)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_default_iterator_put_callout)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_default_iterator_put_chaining_jump)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_default_iterator_put_chaining_return)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_default_iterator_get_user_data_reg)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_default_iterator_release_user_data_reg)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_default_iterator_mark_uncacheable)

static ResinV8StalkerSpecialIterator *
    resin_v8_stalker_special_iterator_new_persistent (ResinV8Stalker * parent);
static void resin_v8_stalker_special_iterator_release_persistent (
    ResinV8StalkerSpecialIterator * self);
static void resin_v8_stalker_special_iterator_on_weak_notify (
    const WeakCallbackInfo<ResinV8StalkerSpecialIterator> & info);
static void resin_v8_stalker_special_iterator_free (
    ResinV8StalkerSpecialIterator * self);
static void resin_v8_stalker_special_iterator_reset (
    ResinV8StalkerSpecialIterator * self, ResinV8CallbackTransformer * transformer,
    ResinStalkerIterator * handle, ResinStalkerOutput * output);
RESINJS_DECLARE_GETTER (resinjs_stalker_special_iterator_get_memory_access)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_special_iterator_next)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_special_iterator_keep)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_special_iterator_put_callout)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_special_iterator_put_chaining_jump)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_special_iterator_put_chaining_return)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_special_iterator_get_user_data_reg)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_special_iterator_release_user_data_reg)
RESINJS_DECLARE_FUNCTION (resinjs_stalker_special_iterator_mark_uncacheable)

static void resin_v8_callout_free (ResinV8Callout * callout);
static void resin_v8_declared_callout_on_invoke (ResinCpuContext * cpu_context,
    gpointer index);
static void resin_v8_callout_site_on_invoke (ResinCpuContext * cpu_context,
    ResinV8CalloutSite * site);
static void resin_v8_callout_on_invoke (ResinCpuContext * cpu_context,
    ResinV8Callout * self);
static void resin_v8_callout_invoke (ResinV8Callout * self,
    ResinCpuContext * cpu_context, ResinV8CallbackTransformer * transformer,
    ResinV8CalloutSite * site);
static Local<Value> resin_v8_callout_site_get_data (ResinV8CalloutSite * self,
    ResinV8CallbackTransformer * transformer, ScriptScope & scope);
static ResinV8CallbackTransformer * resin_v8_callback_transformer_get_current ();

static void resin_v8_call_probe_free (ResinV8CallProbe * probe);
static void resin_v8_call_probe_on_fire (ResinCallDetails * details,
    ResinV8CallProbe * self);

static Intercepted resinjs_probe_args_get_nth (uint32_t index,
    const PropertyCallbackInfo<Value> & info);
static Intercepted resinjs_probe_args_set_nth (uint32_t index,
    Local<Value> value, const PropertyCallbackInfo<Boolean> & info);

static ResinV8StalkerDefaultIterator * resin_v8_stalker_obtain_default_iterator (
    ResinV8Stalker * self);
static void resin_v8_stalker_release_default_iterator (ResinV8Stalker * self,
    ResinV8StalkerDefaultIterator * iterator);
static ResinV8StalkerSpecialIterator * resin_v8_stalker_obtain_special_iterator (
    ResinV8Stalker * self);
static void resin_v8_stalker_release_special_iterator (ResinV8Stalker * self,
    ResinV8StalkerSpecialIterator * iterator);
static ResinV8InstructionValue * resin_v8_stalker_obtain_instruction (
    ResinV8Stalker * self);
static void resin_v8_stalker_release_instruction (ResinV8Stalker * self,
    ResinV8InstructionValue * value);

static Local<Value> resin_make_pointer (gpointer value, gboolean stringify,
    ResinV8Core * core);

static const ResinV8Property resinjs_stalker_values[] =
{
  {
    "trustThreshold",
    resinjs_stalker_get_trust_threshold,
    resinjs_stalker_set_trust_threshold
  },
  {
    "cacheDir",
    resinjs_stalker_get_cache_dir,
    resinjs_stalker_set_cache_dir
  },
  {
    "queueCapacity",
    resinjs_stalker_get_queue_capacity,
    resinjs_stalker_set_queue_capacity
  },
  {
    "queueDrainInterval",
    resinjs_stalker_get_queue_drain_interval,
    resinjs_stalker_set_queue_drain_interval
  },

  { NULL, NULL, NULL }
};

static const ResinV8Function resinjs_stalker_functions[] =
{
  { "flush", resinjs_stalker_flush },
  { "garbageCollect", resinjs_stalker_garbage_collect },
  { "_exclude", resinjs_stalker_exclude },
  { "_follow", resinjs_stalker_follow },
  { "unfollow", resinjs_stalker_unfollow },
  { "invalidate", resinjs_stalker_invalidate },
  { "addCallProbe", resinjs_stalker_add_call_probe },
  { "removeCallProbe", resinjs_stalker_remove_call_probe },
  { "_parse", resinjs_stalker_parse },

  { NULL, NULL }
};

static const ResinV8Property resinjs_stalker_default_iterator_values[] =
{
  { "memoryAccess", resinjs_stalker_default_iterator_get_memory_access, NULL },

  { NULL, NULL, NULL }
};

static const ResinV8Function resinjs_stalker_default_iterator_functions[] =
{
  { "next", resinjs_stalker_default_iterator_next },
  { "keep", resinjs_stalker_default_iterator_keep },
  { "putCallout", resinjs_stalker_default_iterator_put_callout },
  { "putChainingJump", resinjs_stalker_default_iterator_put_chaining_jump },
  { "putChainingReturn", resinjs_stalker_default_iterator_put_chaining_return },
  { "getUserDataReg", resinjs_stalker_default_iterator_get_user_data_reg },
  { "releaseUserDataReg",
    resinjs_stalker_default_iterator_release_user_data_reg },
  { "markUncacheable", resinjs_stalker_default_iterator_mark_uncacheable },

  { NULL, NULL }
};

static const ResinV8Property resinjs_stalker_special_iterator_values[] =
{
  { "memoryAccess", resinjs_stalker_special_iterator_get_memory_access, NULL },

  { NULL, NULL, NULL }
};

static const ResinV8Function resinjs_stalker_special_iterator_functions[] =
{
  { "next", resinjs_stalker_special_iterator_next },
  { "keep", resinjs_stalker_special_iterator_keep },
  { "putCallout", resinjs_stalker_special_iterator_put_callout },
  { "putChainingJump", resinjs_stalker_special_iterator_put_chaining_jump },
  { "putChainingReturn", resinjs_stalker_special_iterator_put_chaining_return },
  { "getUserDataReg", resinjs_stalker_special_iterator_get_user_data_reg },
  { "releaseUserDataReg",
    resinjs_stalker_special_iterator_release_user_data_reg },
  { "markUncacheable", resinjs_stalker_special_iterator_mark_uncacheable },

  { NULL, NULL }
};

void
_resin_v8_stalker_init (ResinV8Stalker * self,
                      ResinV8CodeWriter * writer,
                      ResinV8Instruction * instruction,
                      ResinV8CModule * cmodule,
                      ResinV8Core * core,
                      Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->writer = writer;
  self->instruction = instruction;
  self->cmodule = cmodule;
  self->core = core;

  self->stalker = NULL;
  self->queue_capacity = 16384;
  self->queue_drain_interval = 250;

  self->flush_timer = NULL;

  self->default_iterators = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_v8_stalker_default_iterator_free);
  self->special_iterators = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_v8_stalker_special_iterator_free);

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto stalker = _resin_v8_create_module ("Stalker", scope, isolate);
  _resin_v8_module_add (module, stalker, resinjs_stalker_values, isolate);
  _resin_v8_module_add (module, stalker, resinjs_stalker_functions, isolate);

  {
    auto iter = _resin_v8_create_class ("StalkerDefaultIterator", nullptr, scope,
        module, isolate);
    auto default_writer = Local<FunctionTemplate>::New (isolate,
        *writer->RESIN_V8_DEFAULT_WRITER_FIELD);
    iter->Inherit (default_writer);
    _resin_v8_class_add (iter, resinjs_stalker_default_iterator_values, module,
        isolate);
    _resin_v8_class_add (iter, resinjs_stalker_default_iterator_functions, module,
        isolate);
    iter->InstanceTemplate ()->SetInternalFieldCount (2);
    self->default_iterator = new Global<FunctionTemplate> (isolate, iter);
  }

  {
    auto iter = _resin_v8_create_class ("StalkerSpecialIterator", nullptr, scope,
        module, isolate);
    auto special_writer = Local<FunctionTemplate>::New (isolate,
        *writer->RESIN_V8_SPECIAL_WRITER_FIELD);
    iter->Inherit (special_writer);
    _resin_v8_class_add (iter, resinjs_stalker_special_iterator_values, module,
        isolate);
    _resin_v8_class_add (iter, resinjs_stalker_special_iterator_functions, module,
        isolate);
    iter->InstanceTemplate ()->SetInternalFieldCount (2);
    self->special_iterator = new Global<FunctionTemplate> (isolate, iter);
  }
}

void
_resin_v8_stalker_realize (ResinV8Stalker * self)
{
  auto isolate = self->core->isolate;
  auto context = isolate->GetCurrentContext ();

  {
    auto iter = Local<FunctionTemplate>::New (isolate, *self->default_iterator);
    auto iter_value = iter->GetFunction (context).ToLocalChecked ()
        ->NewInstance (context, 0, nullptr).ToLocalChecked ();
    self->default_iterator_value = new Global<Object> (isolate, iter_value);
  }

  {
    auto iter = Local<FunctionTemplate>::New (isolate, *self->special_iterator);
    auto iter_value = iter->GetFunction (context).ToLocalChecked ()
        ->NewInstance (context, 0, nullptr).ToLocalChecked ();
    self->special_iterator_value = new Global<Object> (isolate, iter_value);
  }

  auto args = ObjectTemplate::New (isolate);
  args->SetInternalFieldCount (2);
  args->SetHandler (IndexedPropertyHandlerConfiguration (
      resinjs_probe_args_get_nth, resinjs_probe_args_set_nth));
  self->probe_args = new Global<ObjectTemplate> (isolate, args);

  self->cached_default_iterator =
      resin_v8_stalker_default_iterator_new_persistent (self);
  self->cached_default_iterator_in_use = FALSE;

  self->cached_special_iterator =
      resin_v8_stalker_special_iterator_new_persistent (self);
  self->cached_special_iterator_in_use = FALSE;

  self->cached_instruction =
      _resin_v8_instruction_new_persistent (self->instruction);
  self->cached_instruction_in_use = FALSE;
}

void
_resin_v8_stalker_flush (ResinV8Stalker * self)
{
  auto core = self->core;
  gboolean pending_garbage;

  if (self->stalker == NULL)
    return;

  {
    ScriptUnlocker unlocker (core);

    resin_stalker_stop (self->stalker);

    pending_garbage = resin_stalker_garbage_collect (self->stalker);
  }

  if (pending_garbage)
  {
    if (self->flush_timer == NULL)
    {
      auto source = g_timeout_source_new (10);
      g_source_set_callback (source,
          (GSourceFunc) resin_v8_stalker_on_flush_timer_tick, self, NULL);
      self->flush_timer = source;

      _resin_v8_core_pin (core);

      {
        ScriptUnlocker unlocker (core);

        g_source_attach (source,
            resin_script_scheduler_get_js_context (core->scheduler));
        g_source_unref (source);
      }
    }
  }
  else
  {
    g_object_unref (self->stalker);
    self->stalker = NULL;
  }
}

static gboolean
resin_v8_stalker_on_flush_timer_tick (ResinV8Stalker * self)
{
  gboolean pending_garbage;

  pending_garbage = resin_stalker_garbage_collect (self->stalker);
  if (!pending_garbage)
  {
    ResinV8Core * core = self->core;

    ScriptScope scope (core->script);
    _resin_v8_core_unpin (core);
    self->flush_timer = NULL;
  }

  return pending_garbage;
}

void
_resin_v8_stalker_dispose (ResinV8Stalker * self)
{
  g_assert (self->flush_timer == NULL);

  _resin_v8_instruction_release_persistent (self->cached_instruction);
  self->cached_instruction = NULL;

  resin_v8_stalker_special_iterator_release_persistent (
      self->cached_special_iterator);
  self->cached_special_iterator = NULL;

  resin_v8_stalker_default_iterator_release_persistent (
      self->cached_default_iterator);
  self->cached_default_iterator = NULL;

  delete self->probe_args;
  self->probe_args = nullptr;

  delete self->special_iterator_value;
  self->special_iterator_value = nullptr;

  delete self->default_iterator_value;
  self->default_iterator_value = nullptr;

  delete self->special_iterator;
  self->special_iterator = nullptr;

  delete self->default_iterator;
  self->default_iterator = nullptr;

  g_hash_table_unref (self->special_iterators);
  self->special_iterators = NULL;

  g_hash_table_unref (self->default_iterators);
  self->default_iterators = NULL;
}

void
_resin_v8_stalker_finalize (ResinV8Stalker * self)
{
}

ResinStalker *
_resin_v8_stalker_get (ResinV8Stalker * self)
{
  if (self->stalker == NULL)
    self->stalker = resin_stalker_new ();

  return self->stalker;
}

void
_resin_v8_stalker_process_pending (ResinV8Stalker * self,
                                 ScriptStalkerScope * scope)
{
  if (scope->pending_level > 0)
  {
    resin_stalker_follow_me (_resin_v8_stalker_get (self), scope->transformer,
        scope->sink);
  }
  else if (scope->pending_level < 0)
  {
    resin_stalker_unfollow_me (_resin_v8_stalker_get (self));
  }
  scope->pending_level = 0;

  g_clear_object (&scope->sink);
  g_clear_object (&scope->transformer);
}

RESINJS_DEFINE_GETTER (resinjs_stalker_get_trust_threshold)
{
  auto stalker = _resin_v8_stalker_get (module);

  info.GetReturnValue ().Set (resin_stalker_get_trust_threshold (stalker));
}

RESINJS_DEFINE_SETTER (resinjs_stalker_set_trust_threshold)
{
  auto stalker = _resin_v8_stalker_get (module);

  gint threshold;
  if (!_resin_v8_int_get (value, &threshold, core))
    return;

  resin_stalker_set_trust_threshold (stalker, threshold);
}

RESINJS_DEFINE_GETTER (resinjs_stalker_get_cache_dir)
{
  auto stalker = _resin_v8_stalker_get (module);

  auto path = resin_stalker_get_cache_dir (stalker);
  if (path == NULL)
  {
    info.GetReturnValue ().SetNull ();
    return;
  }

  info.GetReturnValue ().Set (
      String::NewFromUtf8 (isolate, path).ToLocalChecked ());
}

RESINJS_DEFINE_SETTER (resinjs_stalker_set_cache_dir)
{
  auto stalker = _resin_v8_stalker_get (module);

  if (value->IsNull ())
  {
    resin_stalker_set_cache_dir (stalker, NULL, NULL);
    return;
  }

  if (!value->IsString ())
  {
    _resin_v8_throw_ascii_literal (isolate, "expected a string");
    return;
  }

  String::Utf8Value path (isolate, value);
  GError * error = NULL;
  resin_stalker_set_cache_dir (stalker, *path, &error);
  _resin_v8_maybe_throw (isolate, &error);
}

RESINJS_DEFINE_GETTER (resinjs_stalker_get_queue_capacity)
{
  info.GetReturnValue ().Set (module->queue_capacity);
}

RESINJS_DEFINE_SETTER (resinjs_stalker_set_queue_capacity)
{
  guint capacity;
  if (!_resin_v8_uint_get (value, &capacity, core))
    return;

  module->queue_capacity = capacity;
}

RESINJS_DEFINE_GETTER (resinjs_stalker_get_queue_drain_interval)
{
  info.GetReturnValue ().Set (module->queue_drain_interval);
}

RESINJS_DEFINE_SETTER (resinjs_stalker_set_queue_drain_interval)
{
  guint interval;
  if (!_resin_v8_uint_get (value, &interval, core))
    return;

  module->queue_drain_interval = interval;
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_flush)
{
  auto stalker = _resin_v8_stalker_get (module);

  resin_stalker_flush (stalker);
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_garbage_collect)
{
  auto stalker = _resin_v8_stalker_get (module);

  resin_stalker_garbage_collect (stalker);
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_exclude)
{
  auto stalker = _resin_v8_stalker_get (module);

  gpointer base;
  gsize size;
  if (!_resin_v8_args_parse (args, "pZ", &base, &size))
    return;

  ResinMemoryRange range;
  range.base_address = RESIN_ADDRESS (base);
  range.size = size;

  resin_stalker_exclude (stalker, &range);
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_follow)
{
  auto stalker = _resin_v8_stalker_get (module);

  ResinThreadId thread_id;

  Local<Function> transformer_callback_js;
  ResinStalkerTransformerCallback transformer_callback_c;

  ResinV8EventSinkOptions so;
  so.core = core;
  so.main_context = resin_script_scheduler_get_js_context (core->scheduler);
  so.queue_capacity = module->queue_capacity;
  so.queue_drain_interval = module->queue_drain_interval;

  gpointer user_data;
  GArray * exclusions;
  gchar * cache_key;
  Local<Object> cache_regions_value;
  ResinStalkerUserDataUse cache_user_data_use;
  gpointer cache_restore;
  Local<Array> cache_callouts;
  Local<Function> encode_callout_data, decode_callout_data;

  if (!_resin_v8_args_parse (args, "ZF*?uF?F?ppRs?OupAFF", &thread_id,
      &transformer_callback_js, &transformer_callback_c,
      &so.event_mask, &so.on_receive, &so.on_call_summary,
      &so.on_event, &user_data, &exclusions, &cache_key,
      &cache_regions_value, &cache_user_data_use, &cache_restore,
      &cache_callouts, &encode_callout_data, &decode_callout_data))
    return;

  GError * error = NULL;
  if (cache_key != NULL && !resin_stalker_check_cache_support (stalker, &error))
  {
    g_array_free (exclusions, TRUE);
    _resin_v8_maybe_throw (isolate, &error);
    return;
  }

  so.user_data = user_data;

  ResinStalkerTransformer * transformer = NULL;
  ResinV8CallbackTransformer * cbt = NULL;

  if (!transformer_callback_js.IsEmpty ())
  {
    cbt = (ResinV8CallbackTransformer *)
        g_object_new (RESIN_V8_TYPE_CALLBACK_TRANSFORMER, NULL);
    cbt->callback = new Global<Function> (isolate, transformer_callback_js);
    cbt->encode_data = new Global<Function> (isolate, encode_callout_data);
    cbt->decode_data = new Global<Function> (isolate, decode_callout_data);
    cbt->module = module;

    transformer = RESIN_STALKER_TRANSFORMER (cbt);
  }
  else if (transformer_callback_c != NULL)
  {
    transformer = resin_stalker_transformer_make_from_callback (
        transformer_callback_c, user_data, NULL);
  }

  if (cache_key != NULL)
  {
    auto cache_regions = resin_v8_cache_regions_get (cache_regions_value, core);
    if (cache_regions == NULL)
    {
      g_clear_object (&transformer);
      g_array_free (exclusions, TRUE);
      return;
    }

    if (cbt != NULL)
    {
      cbt->cacheable = TRUE;

      if (!resin_v8_callback_transformer_declare_callouts (cbt, cache_callouts,
          core))
      {
        g_array_free (cache_regions, TRUE);
        g_clear_object (&transformer);
        g_array_free (exclusions, TRUE);
        return;
      }
    }

    auto cacheable_transformer = resin_stalker_transformer_make_cacheable (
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
    auto excluding_transformer = resin_stalker_transformer_make_excluding (
        transformer, (const ResinMemoryRange *) exclusions->data,
        exclusions->len);
    g_clear_object (&transformer);
    transformer = excluding_transformer;
  }
  g_array_free (exclusions, TRUE);

  if (cbt != NULL)
    g_object_set_data (G_OBJECT (transformer), "resinjs-transformer", cbt);

  if (transformer_callback_c != NULL || so.on_event != NULL ||
      cache_restore != NULL)
  {
    if (transformer == NULL)
      transformer = resin_stalker_transformer_make_default ();

    g_object_set_data_full (G_OBJECT (transformer), "anchor",
        resin_v8_follow_anchor_new (module, args,
            RESIN_FUNCPTR_TO_POINTER (transformer_callback_c),
            RESIN_FUNCPTR_TO_POINTER (so.on_event), cache_restore),
        (GDestroyNotify) resin_v8_follow_anchor_free);
  }

  auto sink = resin_v8_event_sink_new (&so);
  if (thread_id == resin_process_get_current_thread_id ())
  {
    ScriptStalkerScope * scope = &core->current_scope->stalker_scope;

    scope->pending_level = 1;

    g_clear_object (&scope->transformer);
    g_clear_object (&scope->sink);
    scope->transformer = transformer;
    scope->sink = sink;
  }
  else
  {
    resin_stalker_follow (stalker, thread_id, transformer, sink);
    g_object_unref (sink);
    g_clear_object (&transformer);
  }
}

static GArray *
resin_v8_cache_regions_get (Local<Object> value,
                          ResinV8Core * core)
{
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  if (!value->IsArray ())
  {
    _resin_v8_throw_ascii_literal (isolate, "expected an array of regions");
    return NULL;
  }
  auto region_values = value.As<Array> ();

  uint32_t length = region_values->Length ();
  auto regions = g_array_sized_new (FALSE, FALSE,
      sizeof (ResinStalkerCacheRegion), length);
  g_array_set_clear_func (regions, (GDestroyNotify) resin_v8_cache_region_clear);
  for (uint32_t i = 0; i != length; i++)
  {
    Local<Value> region_value, name_value;
    ResinStalkerCacheRegion region;
    if (!region_values->Get (context, i).ToLocal (&region_value) ||
        !_resin_v8_memory_range_get (region_value, &region.range, core) ||
        !region_value.As<Object> ()->Get (context,
          _resin_v8_string_new_ascii (isolate, "name")).ToLocal (&name_value))
    {
      g_array_free (regions, TRUE);
      return NULL;
    }
    if (!name_value->IsString ())
    {
      _resin_v8_throw_ascii_literal (isolate,
          "region object has an invalid or missing name property");
      g_array_free (regions, TRUE);
      return NULL;
    }

    String::Utf8Value name (isolate, name_value);
    region.name = g_strdup (*name);
    g_array_append_val (regions, region);
  }

  return regions;
}

static void
resin_v8_cache_region_clear (ResinStalkerCacheRegion * region)
{
  g_free ((gchar *) region->name);
}

static gboolean
resin_v8_callback_transformer_declare_callouts (ResinV8CallbackTransformer * self,
                                              Local<Array> callouts,
                                              ResinV8Core * core)
{
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  uint32_t n = callouts->Length ();
  self->callouts = g_new (ResinV8Callout, n);

  for (uint32_t i = 0; i != n; i++)
  {
    Local<Value> callback;
    if (!callouts->Get (context, i).ToLocal (&callback))
      return FALSE;

    auto callout = &self->callouts[i];
    callout->callback =
        new Global<Function> (isolate, callback.As<Function> ());
    callout->data = nullptr;
    callout->module = self->module;

    self->n_callouts++;
  }

  return TRUE;
}

static ResinV8FollowAnchor *
resin_v8_follow_anchor_new (ResinV8Stalker * module,
                          const ResinV8Args * args,
                          gconstpointer transform,
                          gconstpointer on_event,
                          gconstpointer restore)
{
  auto core = module->core;
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();
  auto info = args->info;

  auto anchor = g_slice_new (ResinV8FollowAnchor);

  auto arguments = Array::New (isolate, info->Length ());
  for (int i = 0; i != info->Length (); i++)
    arguments->Set (context, i, (*info)[i]).Check ();
  anchor->arguments = new Global<Array> (isolate, arguments);

  anchor->cmodules = g_ptr_array_new_with_free_func (
      (GDestroyNotify) _resin_v8_cmodule_entry_unref);
  resin_v8_follow_anchor_hold_cmodule (anchor, module->cmodule, transform);
  resin_v8_follow_anchor_hold_cmodule (anchor, module->cmodule, on_event);
  resin_v8_follow_anchor_hold_cmodule (anchor, module->cmodule, restore);

  anchor->core = core;

  return anchor;
}

static void
resin_v8_follow_anchor_free (ResinV8FollowAnchor * self)
{
  {
    ScriptScope scope (self->core->script);

    g_ptr_array_unref (self->cmodules);
    delete self->arguments;
  }

  g_slice_free (ResinV8FollowAnchor, self);
}

static void
resin_v8_follow_anchor_hold_cmodule (ResinV8FollowAnchor * self,
                                   ResinV8CModule * cmodule,
                                   gconstpointer code)
{
  auto entry = _resin_v8_cmodule_find_entry (cmodule, code);
  if (entry != NULL)
    g_ptr_array_add (self->cmodules, _resin_v8_cmodule_entry_ref (entry));
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_unfollow)
{
  ResinStalker * stalker;
  ResinThreadId current_thread_id = resin_process_get_current_thread_id ();

  stalker = _resin_v8_stalker_get (module);

  ResinThreadId thread_id = current_thread_id;
  if (!_resin_v8_args_parse (args, "|Z", &thread_id))
    return;

  if (thread_id == current_thread_id)
    core->current_scope->stalker_scope.pending_level--;
  else
    resin_stalker_unfollow (stalker, thread_id);
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_invalidate)
{
  ResinStalker * stalker = _resin_v8_stalker_get (module);

  if (info.Length () <= 1)
  {
    gpointer address;
    if (!_resin_v8_args_parse (args, "p", &address))
      return;

    resin_stalker_invalidate (stalker, address);
  }
  else
  {
    ResinThreadId thread_id;
    gpointer address;
    if (!_resin_v8_args_parse (args, "Zp", &thread_id, &address))
      return;

    {
      ScriptUnlocker unlocker (core);

      resin_stalker_invalidate_for_thread (stalker, thread_id, address);
    }
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_add_call_probe)
{
  ResinStalker * stalker = _resin_v8_stalker_get (module);

  gpointer target_address;
  Local<Function> callback_js;
  ResinCallProbeCallback callback_c;
  gpointer user_data = NULL;
  if (!_resin_v8_args_parse (args, "pF*|p", &target_address, &callback_js,
      &callback_c, &user_data))
    return;

  ResinProbeId id;
  if (!callback_js.IsEmpty ())
  {
    auto probe = g_slice_new (ResinV8CallProbe);
    probe->callback = new Global<Function> (isolate, callback_js);
    probe->module = module;

    id = resin_stalker_add_call_probe (stalker, target_address,
        (ResinCallProbeCallback) resin_v8_call_probe_on_fire, probe,
        (GDestroyNotify) resin_v8_call_probe_free);
  }
  else
  {
    id = resin_stalker_add_call_probe (stalker, target_address, callback_c,
        user_data, NULL);
  }

  info.GetReturnValue ().Set (id);
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_remove_call_probe)
{
  ResinProbeId id;
  if (!_resin_v8_args_parse (args, "u", &id))
    return;

  resin_stalker_remove_call_probe (_resin_v8_stalker_get (module), id);
}

RESINJS_DEFINE_FUNCTION (resinjs_stalker_parse)
{
  auto context = isolate->GetCurrentContext ();

  Local<Value> events_value;
  gboolean annotate, stringify;
  if (!_resin_v8_args_parse (args, "Vtt", &events_value, &annotate, &stringify))
    return;

  if (!events_value->IsArrayBuffer ())
  {
    _resin_v8_throw_ascii_literal (isolate, "expected an ArrayBuffer");
    return;
  }

  auto events_store = events_value.As<ArrayBuffer> ()->GetBackingStore ();
  const ResinEvent * events = (const ResinEvent *) events_store->Data ();
  size_t size = events_store->ByteLength ();
  if (size % sizeof (ResinEvent) != 0)
  {
    _resin_v8_throw_ascii_literal (isolate, "invalid buffer shape");
    return;
  }

  size_t count = size / sizeof (ResinEvent);

  auto rows = Array::New (isolate, (int) count);

  const ResinEvent * ev;
  size_t row_index;
  for (ev = events, row_index = 0;
      row_index != count;
      ev++, row_index++)
  {
    Local<Array> row;
    guint column_index = 0;

    switch (ev->type)
    {
      case RESIN_CALL:
      {
        const ResinCallEvent * call = &ev->call;

        if (annotate)
        {
          row = Array::New (isolate, 4);
          row->Set (context, column_index++,
              _resin_v8_string_new_ascii (isolate, "call")).Check ();
        }
        else
        {
          row = Array::New (isolate, 3);
        }

        row->Set (context, column_index++,
            resin_make_pointer (call->location, stringify, core)).Check ();
        row->Set (context, column_index++,
            resin_make_pointer (call->target, stringify, core)).Check ();
        row->Set (context, column_index++, Integer::New (isolate, call->depth))
            .Check ();

        break;
      }
      case RESIN_RET:
      {
        const ResinRetEvent * ret = &ev->ret;

        if (annotate)
        {
          row = Array::New (isolate, 4);
          row->Set (context, column_index++,
              _resin_v8_string_new_ascii (isolate, "ret")).Check ();
        }
        else
        {
          row = Array::New (isolate, 3);
        }

        row->Set (context, column_index++,
            resin_make_pointer (ret->location, stringify, core)).Check ();
        row->Set (context, column_index++,
            resin_make_pointer (ret->target, stringify, core)).Check ();
        row->Set (context, column_index++, Integer::New (isolate, ret->depth))
            .Check ();

        break;
      }
      case RESIN_EXEC:
      {
        const ResinExecEvent * exec = &ev->exec;

        if (annotate)
        {
          row = Array::New (isolate, 2);
          row->Set (context, column_index++,
              _resin_v8_string_new_ascii (isolate, "exec")).Check ();
        }
        else
        {
          row = Array::New (isolate, 1);
        }

        row->Set (context, column_index++,
            resin_make_pointer (exec->location, stringify, core)).Check ();

        break;
      }
      case RESIN_BLOCK:
      {
        const ResinBlockEvent * block = &ev->block;

        if (annotate)
        {
          row = Array::New (isolate, 3);
          row->Set (context, column_index++,
              _resin_v8_string_new_ascii (isolate, "block")).Check ();
        }
        else
        {
          row = Array::New (isolate, 2);
        }

        row->Set (context, column_index++,
            resin_make_pointer (block->start, stringify, core)).Check ();
        row->Set (context, column_index++,
            resin_make_pointer (block->end, stringify, core)).Check ();

        break;
      }
      case RESIN_COMPILE:
      {
        const ResinCompileEvent * compile = &ev->compile;

        if (annotate)
        {
          row = Array::New (isolate, 3);
          row->Set (context, column_index++,
              _resin_v8_string_new_ascii (isolate, "compile")).Check ();
        }
        else
        {
          row = Array::New (isolate, 2);
        }

        row->Set (context, column_index++,
            resin_make_pointer (compile->start, stringify, core)).Check ();
        row->Set (context, column_index++,
            resin_make_pointer (compile->end, stringify, core)).Check ();

        break;
      }
      default:
        _resin_v8_throw_ascii_literal (isolate, "invalid event type");
        return;
    }

    rows->Set (context, (uint32_t) row_index, row).Check ();
  }

  info.GetReturnValue ().Set (rows);
}

static void
resin_v8_callback_transformer_transform_block (
    ResinStalkerTransformer * transformer,
    ResinStalkerIterator * iterator,
    ResinStalkerOutput * output)
{
  ResinV8SystemErrorPreservationScope error_scope;

  auto self = RESIN_V8_CALLBACK_TRANSFORMER_CAST (transformer);
  auto module = self->module;
  auto core = module->core;

  gboolean transform_failed;
  {
    ScriptScope scope (core->script);
    scope.UseStalkerStack (_resin_v8_stalker_get (module));
    auto isolate = core->isolate;
    auto context = isolate->GetCurrentContext ();

    auto callback = Local<Function>::New (isolate, *self->callback);

    ResinV8StalkerDefaultIterator * default_iter = NULL;
    ResinV8StalkerSpecialIterator * special_iter = NULL;
    Global<v8::Object> * iter_object_handle;
    if (output->encoding == RESIN_INSTRUCTION_DEFAULT)
    {
      default_iter = resin_v8_stalker_obtain_default_iterator (module);
      resin_v8_stalker_default_iterator_reset (default_iter, self, iterator,
          output);
      iter_object_handle = default_iter->parent.object;
    }
    else
    {
      special_iter = resin_v8_stalker_obtain_special_iterator (module);
      resin_v8_stalker_special_iterator_reset (special_iter, self, iterator,
          output);
      iter_object_handle = special_iter->parent.object;
    }

    auto iter_object = Local<Object>::New (isolate, *iter_object_handle);

    auto recv = Undefined (isolate);
    Local<Value> argv[] = { iter_object };
    auto result = callback->Call (context, recv, G_N_ELEMENTS (argv), argv);
    transform_failed = result.IsEmpty ();
    if (transform_failed)
      scope.ProcessAnyPendingException ();
    else if (self->cacheable)
      transform_failed =
          !resin_v8_callback_transformer_check_cacheable (self, iterator);

    if (default_iter != NULL)
    {
      resin_v8_stalker_default_iterator_reset (default_iter, NULL, NULL, NULL);
      resin_v8_stalker_release_default_iterator (module, default_iter);
    }
    else
    {
      resin_v8_stalker_special_iterator_reset (special_iter, NULL, NULL, NULL);
      resin_v8_stalker_release_special_iterator (module, special_iter);
    }
  }

  if (transform_failed)
    resin_stalker_unfollow (module->stalker,
        _resin_stalker_iterator_get_thread_id (iterator));
}

static gboolean
resin_v8_callback_transformer_check_cacheable (ResinV8CallbackTransformer * self,
                                             ResinStalkerIterator * iterator)
{
  ResinAddress address;
  if (!_resin_stalker_iterator_find_uncacheable_address (iterator, &address))
    return TRUE;

  auto core = self->module->core;
  auto message = g_strdup_printf ("reference to 0x%" G_GINT64_MODIFIER "x "
      "would make this block uncacheable: declare a region covering it in "
      "cache.regions, or call iterator.markUncacheable() first", address);
  _resin_v8_core_on_unhandled_exception (core, Exception::Error (
      _resin_v8_string_new_ascii (core->isolate, message)));
  g_free (message);

  return FALSE;
}

static void
resin_v8_callback_transformer_class_init (ResinV8CallbackTransformerClass * klass)
{
  auto object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_v8_callback_transformer_dispose;
}

static void
resin_v8_callback_transformer_iface_init (gpointer g_iface,
                                        gpointer iface_data)
{
  auto iface = (ResinStalkerTransformerInterface *) g_iface;

  iface->transform_block = resin_v8_callback_transformer_transform_block;
}

static void
resin_v8_callback_transformer_init (ResinV8CallbackTransformer * self)
{
  self->callout_data = g_ptr_array_new ();
}

static void
resin_v8_callback_transformer_dispose (GObject * object)
{
  auto self = RESIN_V8_CALLBACK_TRANSFORMER_CAST (object);

  ScriptScope scope (self->module->core->script);

  delete self->callback;
  self->callback = nullptr;

  for (guint i = 0; i != self->n_callouts; i++)
    delete self->callouts[i].callback;
  g_clear_pointer (&self->callouts, g_free);
  self->n_callouts = 0;

  delete self->encode_data;
  self->encode_data = nullptr;
  delete self->decode_data;
  self->decode_data = nullptr;

  if (self->callout_data != NULL)
  {
    g_ptr_array_foreach (self->callout_data,
        (GFunc) resin_v8_callout_data_free, NULL);
    g_clear_pointer (&self->callout_data, g_ptr_array_unref);
  }

  G_OBJECT_CLASS (resin_v8_callback_transformer_parent_class)->dispose (object);
}

static void
resin_v8_callout_data_free (Global<Value> * data)
{
  delete data;
}

static void
resin_v8_stalker_iterator_init (ResinV8StalkerIterator * iter,
                              ResinV8Stalker * parent)
{
  iter->handle = NULL;
  iter->transformer = NULL;
  iter->marked_uncacheable = FALSE;
  iter->instruction = NULL;

  iter->module = parent;
}

static void
resin_v8_stalker_iterator_reset (ResinV8StalkerIterator * self,
                               ResinV8CallbackTransformer * transformer,
                               ResinStalkerIterator * handle)
{
  self->handle = handle;
  self->transformer = transformer;
  self->marked_uncacheable = FALSE;

  if (self->instruction != NULL)
  {
    self->instruction->insn = NULL;
    resin_v8_stalker_release_instruction (self->module, self->instruction);
  }
  self->instruction = (handle != NULL)
      ? resin_v8_stalker_obtain_instruction (self->module)
      : NULL;
}

static gboolean
resin_v8_stalker_iterator_check_valid (ResinV8StalkerIterator * self,
                                     Isolate * isolate)
{
  if (self->handle == NULL)
  {
    _resin_v8_throw (isolate, "invalid operation");
    return FALSE;
  }

  return TRUE;
}

static void
resin_v8_stalker_iterator_get_memory_access (
    ResinV8StalkerIterator * self,
    const PropertyCallbackInfo<Value> & info,
    Isolate * isolate)
{
  if (!resin_v8_stalker_iterator_check_valid (self, isolate))
    return;

  Local<String> val;
  switch (resin_stalker_iterator_get_memory_access (self->handle))
  {
    case RESIN_MEMORY_ACCESS_OPEN:
      val = _resin_v8_string_new_ascii (isolate, "open");
      break;
    case RESIN_MEMORY_ACCESS_EXCLUSIVE:
      val = _resin_v8_string_new_ascii (isolate, "exclusive");
      break;
    default:
      g_assert_not_reached ();
  }
  info.GetReturnValue ().Set (val);
}

static void
resin_v8_stalker_iterator_next (ResinV8StalkerIterator * self,
                              const FunctionCallbackInfo<Value> & info,
                              Isolate * isolate)
{
  if (!resin_v8_stalker_iterator_check_valid (self, isolate))
    return;

  if (resin_stalker_iterator_next (self->handle, &self->instruction->insn))
  {
    info.GetReturnValue ().Set (
        Local<Object>::New (isolate, *self->instruction->object));
  }
  else
  {
    info.GetReturnValue ().SetNull ();
  }
}

static void
resin_v8_stalker_iterator_keep (ResinV8StalkerIterator * self,
                              Isolate * isolate)
{
  if (!resin_v8_stalker_iterator_check_valid (self, isolate))
    return;

  resin_stalker_iterator_keep (self->handle);
}

static void
resin_v8_stalker_iterator_put_callout (ResinV8StalkerIterator * self,
                                     const ResinV8Args * args,
                                     Isolate * isolate)
{
  if (!resin_v8_stalker_iterator_check_valid (self, isolate))
    return;

  Local<Function> callback_js;
  ResinStalkerCallout callback_c;
  Local<Value> data = Undefined (isolate);
  if (!_resin_v8_args_parse (args, "F*|V", &callback_js, &callback_c, &data))
    return;

  if (!callback_js.IsEmpty ())
  {
    guint index;
    if (!self->marked_uncacheable &&
        resin_v8_stalker_iterator_find_declared_callout (self, callback_js,
            isolate, &index))
    {
      if (!data->IsUndefined ())
      {
        resin_v8_stalker_iterator_put_callout_site (self, index, data, isolate);
        return;
      }

      resin_stalker_iterator_put_callout (self->handle,
          resin_v8_declared_callout_on_invoke, GSIZE_TO_POINTER (index), NULL);
      return;
    }

    if (self->transformer->cacheable && !self->marked_uncacheable)
    {
      _resin_v8_throw_ascii_literal (isolate, "undeclared callout would make "
          "this block uncacheable: declare it in cache.callouts, or call "
          "iterator.markUncacheable() first");
      return;
    }

    auto callout = g_slice_new (ResinV8Callout);
    callout->callback = new Global<Function> (isolate, callback_js);
    callout->data = new Global<Value> (isolate, data);
    callout->module = self->module;

    resin_stalker_iterator_put_callout (self->handle,
        (ResinStalkerCallout) resin_v8_callout_on_invoke, callout,
        (GDestroyNotify) resin_v8_callout_free);
  }
  else
  {
    gpointer user_data = NULL;
    if (!data->IsUndefined () &&
        !_resin_v8_native_pointer_get (data, &user_data, self->module->core))
      return;

    resin_stalker_iterator_put_callout (self->handle, callback_c, user_data,
        NULL);
  }
}

static gboolean
resin_v8_stalker_iterator_find_declared_callout (ResinV8StalkerIterator * self,
                                               Local<Function> callback,
                                               Isolate * isolate,
                                               guint * index)
{
  auto transformer = self->transformer;

  for (guint i = 0; i != transformer->n_callouts; i++)
  {
    auto callout = &transformer->callouts[i];

    if (Local<Function>::New (isolate, *callout->callback)->StrictEquals (
        callback))
    {
      *index = i;
      return TRUE;
    }
  }

  return FALSE;
}

static void
resin_v8_stalker_iterator_put_callout_site (ResinV8StalkerIterator * self,
                                          guint index,
                                          Local<Value> data,
                                          Isolate * isolate)
{
  auto core = self->module->core;
  auto context = isolate->GetCurrentContext ();

  auto encode = Local<Function>::New (isolate, *self->transformer->encode_data);
  Local<Value> encoded_value;
  if (!encode->Call (context, Undefined (isolate), 1, &data)
      .ToLocal (&encoded_value))
    return;
  auto encoded = encoded_value.As<Array> ();
  String::Utf8Value text (isolate,
      encoded->Get (context, 0).ToLocalChecked ());
  auto pointers =
      encoded->Get (context, 1).ToLocalChecked ().As<Array> ();
  guint32 n_pointers = pointers->Length ();
  guint32 text_size = text.length ();

  auto size = resin_v8_callout_site_measure (n_pointers, text_size);
  auto site = (ResinV8CalloutSite *) _resin_stalker_iterator_reserve_data (
      self->handle, size);
  if (site == NULL)
  {
    _resin_v8_throw_ascii (isolate, "callout data takes %" G_GSIZE_FORMAT
        " bytes, but the callouts of one instruction can carry at most %u "
        "bytes in total", size, RESIN_STALKER_INSTRUCTION_DATA_CAPACITY);
    return;
  }

  site->callout_index = index;
  site->n_pointers = n_pointers;
  site->text_size = text_size;
  memcpy (site->pointers + n_pointers, *text, text_size);

  for (guint32 i = 0; i != n_pointers; i++)
  {
    if (!_resin_v8_native_pointer_get (
        pointers->Get (context, i).ToLocalChecked (),
        (gpointer *) &site->pointers[i], core))
      return;

    if (!_resin_stalker_iterator_note_address (self->handle,
        &site->pointers[i]))
    {
      _resin_v8_throw_ascii (isolate, "pointer 0x%" G_GINT64_MODIFIER "x in "
          "callout data would make this block uncacheable: declare a region "
          "covering it in cache.regions, or call iterator.markUncacheable() "
          "first", RESIN_ADDRESS (site->pointers[i]));
      return;
    }
  }

  resin_stalker_iterator_put_callout (self->handle,
      (ResinStalkerCallout) resin_v8_callout_site_on_invoke, site, NULL);
}

static gsize
resin_v8_callout_site_measure (guint n_pointers,
                             gsize text_size)
{
  return RESIN_ALIGN_SIZE (G_STRUCT_OFFSET (ResinV8CalloutSite, pointers) +
      (n_pointers * sizeof (gpointer)) + text_size, 8);
}

static void
resin_v8_stalker_iterator_put_chaining_jump (ResinV8StalkerIterator * self,
                                           const ResinV8Args * args,
                                           Isolate * isolate)
{
  if (!resin_v8_stalker_iterator_check_valid (self, isolate))
    return;

  gpointer target;
  if (!_resin_v8_args_parse (args, "p", &target))
    return;

  resin_stalker_iterator_put_chaining_jump (self->handle, target);
}

static void
resin_v8_stalker_iterator_put_chaining_return (ResinV8StalkerIterator * self,
                                             Isolate * isolate)
{
  if (!resin_v8_stalker_iterator_check_valid (self, isolate))
    return;

  resin_stalker_iterator_put_chaining_return (self->handle);
}

static void
resin_v8_stalker_iterator_get_user_data_reg (
    ResinV8StalkerIterator * self,
    const FunctionCallbackInfo<Value> & info,
    Isolate * isolate)
{
  ResinCpuReg reg;

  if (!resin_v8_stalker_iterator_check_valid (self, isolate))
    return;

  reg = resin_stalker_iterator_get_user_data_reg (self->handle);

  info.GetReturnValue ().Set (_resin_v8_string_new_ascii (isolate,
      cs_reg_name (resin_stalker_iterator_get_capstone (self->handle), reg)));
}

static void
resin_v8_stalker_iterator_release_user_data_reg (ResinV8StalkerIterator * self,
                                               Isolate * isolate)
{
  if (!resin_v8_stalker_iterator_check_valid (self, isolate))
    return;

  resin_stalker_iterator_release_user_data_reg (self->handle);
}

static void
resin_v8_stalker_iterator_mark_uncacheable (ResinV8StalkerIterator * self,
                                          Isolate * isolate)
{
  if (!resin_v8_stalker_iterator_check_valid (self, isolate))
    return;

  resin_stalker_iterator_mark_uncacheable (self->handle);
  self->marked_uncacheable = TRUE;
}

static ResinV8StalkerDefaultIterator *
resin_v8_stalker_default_iterator_new_persistent (ResinV8Stalker * parent)
{
  auto isolate = parent->core->isolate;

  auto iter = g_slice_new (ResinV8StalkerDefaultIterator);

  auto writer = &iter->parent;
  _resin_v8_default_writer_init (writer, parent->writer);

  resin_v8_stalker_iterator_init (&iter->iterator, parent);

  auto iter_value =
      Local<Object>::New (isolate, *parent->default_iterator_value);
  auto object = iter_value->Clone ();
  object->SetAlignedPointerInInternalField (0, writer,
      kEmbedderDataTypeTagDefault);
  object->SetAlignedPointerInInternalField (1, iter,
      kEmbedderDataTypeTagDefault);
  writer->object = new Global<Object> (isolate, object);

  return iter;
}

static void
resin_v8_stalker_default_iterator_release_persistent (
    ResinV8StalkerDefaultIterator * self)
{
  auto object = self->parent.object;

  object->SetWeak (self, resin_v8_stalker_default_iterator_on_weak_notify,
      WeakCallbackType::kParameter);

  g_hash_table_add (self->iterator.module->default_iterators, self);
}

static void
resin_v8_stalker_default_iterator_on_weak_notify (
    const WeakCallbackInfo<ResinV8StalkerDefaultIterator> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();

  g_hash_table_remove (self->iterator.module->default_iterators, self);
}

static void
resin_v8_stalker_default_iterator_free (ResinV8StalkerDefaultIterator * self)
{
  _resin_v8_default_writer_finalize (&self->parent);

  g_slice_free (ResinV8StalkerDefaultIterator, self);
}

static void
resin_v8_stalker_default_iterator_reset (ResinV8StalkerDefaultIterator * self,
                                       ResinV8CallbackTransformer * transformer,
                                       ResinStalkerIterator * handle,
                                       ResinStalkerOutput * output)
{
  _resin_v8_default_writer_reset (&self->parent, (ResinV8DefaultWriterImpl *)
      ((output != NULL) ? output->writer.instance : NULL));
  resin_v8_stalker_iterator_reset (&self->iterator, transformer, handle);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_GETTER (
    resinjs_stalker_default_iterator_get_memory_access,
    ResinV8StalkerDefaultIterator)
{
  resin_v8_stalker_iterator_get_memory_access (&self->iterator, info, isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (resinjs_stalker_default_iterator_next,
                                     ResinV8StalkerDefaultIterator)
{
  resin_v8_stalker_iterator_next (&self->iterator, info, isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (resinjs_stalker_default_iterator_keep,
                                     ResinV8StalkerDefaultIterator)
{
  resin_v8_stalker_iterator_keep (&self->iterator, isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (resinjs_stalker_default_iterator_put_callout,
                                     ResinV8StalkerDefaultIterator)
{
  resin_v8_stalker_iterator_put_callout (&self->iterator, args, isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    resinjs_stalker_default_iterator_put_chaining_jump,
    ResinV8StalkerDefaultIterator)
{
  resin_v8_stalker_iterator_put_chaining_jump (&self->iterator, args,
      isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    resinjs_stalker_default_iterator_put_chaining_return,
    ResinV8StalkerDefaultIterator)
{
  resin_v8_stalker_iterator_put_chaining_return (&self->iterator, isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    resinjs_stalker_default_iterator_get_user_data_reg,
    ResinV8StalkerDefaultIterator)
{
  resin_v8_stalker_iterator_get_user_data_reg (&self->iterator, info, isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    resinjs_stalker_default_iterator_release_user_data_reg,
    ResinV8StalkerDefaultIterator)
{
  resin_v8_stalker_iterator_release_user_data_reg (&self->iterator, isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    resinjs_stalker_default_iterator_mark_uncacheable,
    ResinV8StalkerDefaultIterator)
{
  resin_v8_stalker_iterator_mark_uncacheable (&self->iterator, isolate);
}

static ResinV8StalkerSpecialIterator *
resin_v8_stalker_special_iterator_new_persistent (ResinV8Stalker * parent)
{
  auto isolate = parent->core->isolate;

  auto iter = g_slice_new (ResinV8StalkerSpecialIterator);

  auto writer = &iter->parent;
  _resin_v8_special_writer_init (writer, parent->writer);

  resin_v8_stalker_iterator_init (&iter->iterator, parent);

  auto iter_value =
      Local<Object>::New (isolate, *parent->special_iterator_value);
  auto object = iter_value->Clone ();
  object->SetAlignedPointerInInternalField (0, writer,
      kEmbedderDataTypeTagDefault);
  object->SetAlignedPointerInInternalField (1, iter,
      kEmbedderDataTypeTagDefault);
  writer->object = new Global<Object> (isolate, object);

  return iter;
}

static void
resin_v8_stalker_special_iterator_release_persistent (
    ResinV8StalkerSpecialIterator * self)
{
  auto object = self->parent.object;

  object->SetWeak (self, resin_v8_stalker_special_iterator_on_weak_notify,
      WeakCallbackType::kParameter);

  g_hash_table_add (self->iterator.module->special_iterators, self);
}

static void
resin_v8_stalker_special_iterator_on_weak_notify (
    const WeakCallbackInfo<ResinV8StalkerSpecialIterator> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();

  g_hash_table_remove (self->iterator.module->special_iterators, self);
}

static void
resin_v8_stalker_special_iterator_free (ResinV8StalkerSpecialIterator * self)
{
  _resin_v8_special_writer_finalize (&self->parent);

  g_slice_free (ResinV8StalkerSpecialIterator, self);
}

static void
resin_v8_stalker_special_iterator_reset (ResinV8StalkerSpecialIterator * self,
                                       ResinV8CallbackTransformer * transformer,
                                       ResinStalkerIterator * handle,
                                       ResinStalkerOutput * output)
{
  _resin_v8_special_writer_reset (&self->parent, (ResinV8SpecialWriterImpl *)
      ((output != NULL) ? output->writer.instance : NULL));
  resin_v8_stalker_iterator_reset (&self->iterator, transformer, handle);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_GETTER (
    resinjs_stalker_special_iterator_get_memory_access,
    ResinV8StalkerSpecialIterator)
{
  resin_v8_stalker_iterator_get_memory_access (&self->iterator, info, isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (resinjs_stalker_special_iterator_next,
                                     ResinV8StalkerSpecialIterator)
{
  resin_v8_stalker_iterator_next (&self->iterator, info, isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (resinjs_stalker_special_iterator_keep,
                                     ResinV8StalkerSpecialIterator)
{
  resin_v8_stalker_iterator_keep (&self->iterator, isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (resinjs_stalker_special_iterator_put_callout,
                                     ResinV8StalkerSpecialIterator)
{
  resin_v8_stalker_iterator_put_callout (&self->iterator, args, isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    resinjs_stalker_special_iterator_put_chaining_jump,
    ResinV8StalkerSpecialIterator)
{
  resin_v8_stalker_iterator_put_chaining_jump (&self->iterator, args,
      isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    resinjs_stalker_special_iterator_put_chaining_return,
    ResinV8StalkerSpecialIterator)
{
  resin_v8_stalker_iterator_put_chaining_return (&self->iterator, isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    resinjs_stalker_special_iterator_get_user_data_reg,
    ResinV8StalkerSpecialIterator)
{
  resin_v8_stalker_iterator_get_user_data_reg (&self->iterator, info, isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    resinjs_stalker_special_iterator_release_user_data_reg,
    ResinV8StalkerSpecialIterator)
{
  resin_v8_stalker_iterator_release_user_data_reg (&self->iterator, isolate);
}

RESINJS_DEFINE_DIRECT_SUBCLASS_METHOD (
    resinjs_stalker_special_iterator_mark_uncacheable,
    ResinV8StalkerSpecialIterator)
{
  resin_v8_stalker_iterator_mark_uncacheable (&self->iterator, isolate);
}

static void
resin_v8_callout_free (ResinV8Callout * callout)
{
  ScriptScope scope (callout->module->core->script);

  delete callout->callback;
  delete callout->data;

  g_slice_free (ResinV8Callout, callout);
}

static void
resin_v8_declared_callout_on_invoke (ResinCpuContext * cpu_context,
                                   gpointer index)
{
  auto transformer = resin_v8_callback_transformer_get_current ();

  resin_v8_callout_invoke (&transformer->callouts[GPOINTER_TO_SIZE (index)],
      cpu_context, transformer, NULL);
}

static void
resin_v8_callout_site_on_invoke (ResinCpuContext * cpu_context,
                               ResinV8CalloutSite * site)
{
  auto transformer = resin_v8_callback_transformer_get_current ();

  resin_v8_callout_invoke (&transformer->callouts[site->callout_index],
      cpu_context, transformer, site);
}

static void
resin_v8_callout_on_invoke (ResinCpuContext * cpu_context,
                          ResinV8Callout * self)
{
  resin_v8_callout_invoke (self, cpu_context, NULL, NULL);
}

static void
resin_v8_callout_invoke (ResinV8Callout * self,
                       ResinCpuContext * cpu_context,
                       ResinV8CallbackTransformer * transformer,
                       ResinV8CalloutSite * site)
{
  ResinV8SystemErrorPreservationScope error_scope;

  auto core = self->module->core;
  ScriptScope scope (core->script);
  scope.UseStalkerStack (_resin_v8_stalker_get (self->module));
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto cpu_context_value = _resin_v8_cpu_context_new_mutable (cpu_context, core);

  Local<Value> data;
  if (site != NULL)
    data = resin_v8_callout_site_get_data (site, transformer, scope);
  else if (self->data != nullptr)
    data = Local<Value>::New (isolate, *self->data);
  else
    data = Undefined (isolate);

  auto callback (Local<Function>::New (isolate, *self->callback));
  auto recv = Undefined (isolate);
  Local<Value> argv[] = { cpu_context_value, data };
  auto result = callback->Call (context, recv, G_N_ELEMENTS (argv), argv);
  if (result.IsEmpty ())
    scope.ProcessAnyPendingException ();

  _resin_v8_cpu_context_free_later (
      new Global<Object> (isolate, cpu_context_value), core);
}

static Local<Value>
resin_v8_callout_site_get_data (ResinV8CalloutSite * self,
                              ResinV8CallbackTransformer * transformer,
                              ScriptScope & scope)
{
  auto module = transformer->module;
  auto core = module->core;
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  if (self->data != nullptr)
    return Local<Value>::New (isolate, *self->data);

  auto text = String::NewFromUtf8 (isolate,
      (const char *) (self->pointers + self->n_pointers),
      NewStringType::kNormal, self->text_size).ToLocalChecked ();
  auto pointers = Array::New (isolate, self->n_pointers);
  for (guint32 i = 0; i != self->n_pointers; i++)
  {
    pointers->Set (context, i,
        _resin_v8_native_pointer_new ((gpointer) self->pointers[i], core))
        .Check ();
  }

  auto decode = Local<Function>::New (isolate, *transformer->decode_data);
  Local<Value> argv[] = { text, pointers };
  Local<Value> data;
  if (!decode->Call (context, Undefined (isolate), G_N_ELEMENTS (argv), argv)
      .ToLocal (&data))
  {
    scope.ProcessAnyPendingException ();
    return Undefined (isolate);
  }

  auto owner = (ResinV8CallbackTransformer *) g_object_get_data (
      G_OBJECT (_resin_stalker_get_current_store_transformer ()),
      "resinjs-transformer");
  self->data = new Global<Value> (isolate, data);
  g_ptr_array_add (owner->callout_data, self->data);

  return data;
}

static ResinV8CallbackTransformer *
resin_v8_callback_transformer_get_current ()
{
  return (ResinV8CallbackTransformer *) g_object_get_data (
      G_OBJECT (_resin_stalker_get_current_transformer ()), "resinjs-transformer");
}

static void
resin_v8_call_probe_free (ResinV8CallProbe * probe)
{
  ScriptScope scope (probe->module->core->script);

  delete probe->callback;

  g_slice_free (ResinV8CallProbe, probe);
}

static void
resin_v8_call_probe_on_fire (ResinCallDetails * details,
                           ResinV8CallProbe * self)
{
  ResinV8SystemErrorPreservationScope error_scope;

  auto core = self->module->core;
  ScriptScope scope (core->script);
  scope.UseStalkerStack (_resin_v8_stalker_get (self->module));
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto probe_args =
      Local<ObjectTemplate>::New (isolate, *self->module->probe_args);
  auto args = probe_args->NewInstance (context).ToLocalChecked ();
  args->SetAlignedPointerInInternalField (0, self, kEmbedderDataTypeTagDefault);
  args->SetAlignedPointerInInternalField (1, details,
      kEmbedderDataTypeTagDefault);

  auto callback (Local<Function>::New (isolate, *self->callback));
  auto recv = Undefined (isolate);
  Local<Value> argv[] = { args };
  auto result = callback->Call (context, recv, G_N_ELEMENTS (argv), argv);
  if (result.IsEmpty ())
    scope.ProcessAnyPendingException ();

  args->SetAlignedPointerInInternalField (0, nullptr,
      kEmbedderDataTypeTagDefault);
  args->SetAlignedPointerInInternalField (1, nullptr,
      kEmbedderDataTypeTagDefault);
}

static Intercepted
resinjs_probe_args_get_nth (uint32_t index,
                          const PropertyCallbackInfo<Value> & info)
{
  auto wrapper = info.Holder ();
  auto self =
      (ResinV8CallProbe *) wrapper->GetAlignedPointerFromInternalField (0,
          kEmbedderDataTypeTagDefault);
  auto call =
      (ResinCallDetails *) wrapper->GetAlignedPointerFromInternalField (1,
          kEmbedderDataTypeTagDefault);
  auto core = self->module->core;

  if (call == nullptr)
  {
    _resin_v8_throw_ascii_literal (core->isolate, "invalid operation");
    return Intercepted::kYes;
  }

  info.GetReturnValue ().Set (
      _resin_v8_native_pointer_new (
          resin_cpu_context_get_nth_argument (call->cpu_context, index), core));

  return Intercepted::kYes;
}

static Intercepted
resinjs_probe_args_set_nth (uint32_t index,
                          Local<Value> value,
                          const PropertyCallbackInfo<Boolean> & info)
{
  auto wrapper = info.Holder ();
  auto self =
      (ResinV8CallProbe *) wrapper->GetAlignedPointerFromInternalField (0,
          kEmbedderDataTypeTagDefault);
  auto call =
      (ResinCallDetails *) wrapper->GetAlignedPointerFromInternalField (1,
          kEmbedderDataTypeTagDefault);
  auto core = self->module->core;

  if (call == nullptr)
  {
    _resin_v8_throw_ascii_literal (core->isolate, "invalid operation");
    return Intercepted::kYes;
  }

  gpointer raw_value;
  if (!_resin_v8_native_pointer_get (value, &raw_value, core))
    return Intercepted::kYes;

  resin_cpu_context_replace_nth_argument (call->cpu_context, index, raw_value);

  return Intercepted::kYes;
}

static ResinV8StalkerDefaultIterator *
resin_v8_stalker_obtain_default_iterator (ResinV8Stalker * self)
{
  ResinV8StalkerDefaultIterator * iterator;

  if (!self->cached_default_iterator_in_use)
  {
    iterator = self->cached_default_iterator;
    self->cached_default_iterator_in_use = TRUE;
  }
  else
  {
    iterator = resin_v8_stalker_default_iterator_new_persistent (self);
  }

  return iterator;
}

static void
resin_v8_stalker_release_default_iterator (ResinV8Stalker * self,
                                         ResinV8StalkerDefaultIterator * iterator)
{
  if (iterator == self->cached_default_iterator)
    self->cached_default_iterator_in_use = FALSE;
  else
    resin_v8_stalker_default_iterator_release_persistent (iterator);
}

static ResinV8StalkerSpecialIterator *
resin_v8_stalker_obtain_special_iterator (ResinV8Stalker * self)
{
  ResinV8StalkerSpecialIterator * iterator;

  if (!self->cached_special_iterator_in_use)
  {
    iterator = self->cached_special_iterator;
    self->cached_special_iterator_in_use = TRUE;
  }
  else
  {
    iterator = resin_v8_stalker_special_iterator_new_persistent (self);
  }

  return iterator;
}

static void
resin_v8_stalker_release_special_iterator (ResinV8Stalker * self,
                                         ResinV8StalkerSpecialIterator * iterator)
{
  if (iterator == self->cached_special_iterator)
    self->cached_special_iterator_in_use = FALSE;
  else
    resin_v8_stalker_special_iterator_release_persistent (iterator);
}

static ResinV8InstructionValue *
resin_v8_stalker_obtain_instruction (ResinV8Stalker * self)
{
  ResinV8InstructionValue * value;

  if (!self->cached_instruction_in_use)
  {
    value = self->cached_instruction;
    self->cached_instruction_in_use = TRUE;
  }
  else
  {
    value = _resin_v8_instruction_new_persistent (self->instruction);
  }

  return value;
}

static void
resin_v8_stalker_release_instruction (ResinV8Stalker * self,
                                    ResinV8InstructionValue * value)
{
  if (value == self->cached_instruction)
  {
    self->cached_instruction_in_use = FALSE;
  }
  else
  {
    _resin_v8_instruction_release_persistent (value);
  }
}

static Local<Value>
resin_make_pointer (gpointer value,
                  gboolean stringify,
                  ResinV8Core * core)
{
  if (stringify)
  {
    gchar str[32];

    g_sprintf (str, "0x%" G_GSIZE_MODIFIER "x", GPOINTER_TO_SIZE (value));

    return _resin_v8_string_new_ascii (core->isolate, str);
  }
  else
  {
    return _resin_v8_native_pointer_new (value, core);
  }
}
