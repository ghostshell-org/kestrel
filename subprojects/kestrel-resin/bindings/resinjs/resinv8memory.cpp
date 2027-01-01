/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2021 Abdelrahman Eid <hot3eed@gmail.com>
 * Copyright (C) 2023 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2025 Kenjiro Ichise <ichise@doranekosystems.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8memory.h"

#include "resinansi.h"
#include "resinv8macros.h"
#include "resinv8scope.h"

#define RESINJS_MODULE_NAME Memory

using namespace v8;

struct ResinMemoryPatchContext
{
  Local<Function> apply;
  gboolean has_pending_exception;

  ResinV8Core * core;
};

struct ResinMemoryScanContext
{
  ResinMemoryRange range;
  ResinMatchPattern * pattern;
  Global<Function> * on_match;
  Global<Function> * on_error;
  Global<Function> * on_complete;

  ResinV8Core * core;
};

struct ResinMemoryScanSyncContext
{
  Local<Array> matches;

  ResinV8Core * core;
};

RESINJS_DECLARE_FUNCTION (resinjs_memory_alloc)
RESINJS_DECLARE_FUNCTION (resinjs_memory_copy)
RESINJS_DECLARE_FUNCTION (resinjs_memory_protect)
RESINJS_DECLARE_FUNCTION (resinjs_memory_query_protection)
RESINJS_DECLARE_FUNCTION (resinjs_memory_patch_code)
static void resin_memory_patch_context_apply (gpointer mem,
    ResinMemoryPatchContext * self);
RESINJS_DECLARE_FUNCTION (resinjs_memory_check_code_pointer)
RESINJS_DECLARE_FUNCTION (resinjs_memory_alloc_ansi_string)
RESINJS_DECLARE_FUNCTION (resinjs_memory_alloc_utf8_string)
RESINJS_DECLARE_FUNCTION (resinjs_memory_alloc_utf16_string)
RESINJS_DECLARE_FUNCTION (resinjs_memory_scan)
static void resin_memory_scan_context_free (ResinMemoryScanContext * self);
static void resin_memory_scan_context_run (ResinMemoryScanContext * self);
static gboolean resin_memory_scan_context_emit_match (ResinAddress address,
    gsize size, ResinMemoryScanContext * self);
RESINJS_DECLARE_FUNCTION (resinjs_memory_scan_sync)
static gboolean resin_append_match (ResinAddress address, gsize size,
    ResinMemoryScanSyncContext * ctx);
RESINJS_DECLARE_FUNCTION (resinjs_memory_find_pointers)

RESINJS_DECLARE_FUNCTION (resinjs_memory_access_monitor_enable)
RESINJS_DECLARE_FUNCTION (resinjs_memory_access_monitor_disable)
static void resin_v8_memory_clear_monitor (ResinV8Memory * self);
static void resin_v8_memory_on_access (ResinMemoryAccessMonitor * monitor,
    const ResinMemoryAccessDetails * details, ResinV8Memory * self);

static const ResinV8Function resinjs_memory_functions[] =
{
  { "_alloc", resinjs_memory_alloc },
  { "copy", resinjs_memory_copy },
  { "protect", resinjs_memory_protect },
  { "queryProtection", resinjs_memory_query_protection },
  { "_patchCode", resinjs_memory_patch_code },
  { "_checkCodePointer", resinjs_memory_check_code_pointer },
  { "allocAnsiString", resinjs_memory_alloc_ansi_string },
  { "allocUtf8String", resinjs_memory_alloc_utf8_string },
  { "allocUtf16String", resinjs_memory_alloc_utf16_string },
  { "_scan", resinjs_memory_scan },
  { "scanSync", resinjs_memory_scan_sync },
  { "findPointers", resinjs_memory_find_pointers },

  { NULL, NULL }
};

static const ResinV8Function resinjs_memory_access_monitor_functions[] =
{
  { "enable", resinjs_memory_access_monitor_enable },
  { "disable", resinjs_memory_access_monitor_disable },

  { NULL, NULL }
};

void
_resin_v8_memory_init (ResinV8Memory * self,
                     ResinV8Core * core,
                     Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto memory = _resin_v8_create_module ("Memory", scope, isolate);
  _resin_v8_module_add (module, memory, resinjs_memory_functions, isolate);

  auto monitor = _resin_v8_create_module ("MemoryAccessMonitor", scope, isolate);
  _resin_v8_module_add (module, monitor, resinjs_memory_access_monitor_functions,
      isolate);
}

void
_resin_v8_memory_realize (ResinV8Memory * self)
{
}

void
_resin_v8_memory_dispose (ResinV8Memory * self)
{
  resin_v8_memory_clear_monitor (self);
}

void
_resin_v8_memory_finalize (ResinV8Memory * self)
{
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_alloc)
{
  gsize size;
  ResinPageProtection prot;
  ResinAddressSpec spec;
  if (!_resin_v8_args_parse (args, "ZmpZ", &size, &prot, &spec.near_address,
      &spec.max_distance))
    return;

  if (size == 0 || size > 0x7fffffff)
  {
    _resin_v8_throw_ascii_literal (isolate, "invalid size");
    return;
  }

  ResinV8NativeResource * res;

  gsize page_size = resin_query_page_size ();

  if (spec.near_address != NULL)
  {
    gpointer result;

    if ((size % page_size) != 0)
    {
      return _resin_v8_throw_ascii_literal (isolate,
          "size must be a multiple of page size");
    }

    result = resin_memory_allocate_near (&spec, size, page_size, prot);
    if (result == NULL)
    {
      return _resin_v8_throw_ascii_literal (isolate,
          "unable to allocate free page(s) near address");
    }
    if (prot == RESIN_PAGE_NO_ACCESS)
      resin_memory_recommit (result, size, prot);

    res = _resin_v8_native_resource_new_from_pages (result, size, core);
  }
  else
  {
    if ((size % page_size) != 0)
    {
      if ((prot & RESIN_PAGE_EXECUTE) != 0)
      {
        return _resin_v8_throw_ascii_literal (isolate,
            "size must be a multiple of page size");
      }

      res = _resin_v8_native_resource_new (g_malloc0 (size), size, g_free, core);
    }
    else
    {
      gpointer result;

      result = resin_memory_allocate (NULL, size, page_size, prot);
      if (prot == RESIN_PAGE_NO_ACCESS)
        resin_memory_recommit (result, size, prot);

      res = _resin_v8_native_resource_new_from_pages (result, size, core);
    }
  }

  info.GetReturnValue ().Set (Local<Object>::New (isolate, *res->instance));
}

#ifdef _MSC_VER
# pragma warning (push)
# pragma warning (disable: 4611)
#endif

RESINJS_DEFINE_FUNCTION (resinjs_memory_copy)
{
  gpointer destination, source;
  gsize size;
  if (!_resin_v8_args_parse (args, "ppZ", &destination, &source, &size))
    return;

  if (size == 0)
  {
    return;
  }
  else if (size > 0x7fffffff)
  {
    _resin_v8_throw_ascii_literal (isolate, "invalid size");
    return;
  }

  auto exceptor = args->core->exceptor;
  ResinExceptorScope scope;

  resin_suspend_tag_checks ();

  if (resin_exceptor_try (exceptor, &scope))
  {
    memmove (destination, source, size);
  }

  resin_resume_tag_checks ();

  if (resin_exceptor_catch (exceptor, &scope))
  {
    _resin_v8_throw_native (&scope.exception, core);
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_protect)
{
  gpointer address;
  gsize size;
  ResinPageProtection prot;
  if (!_resin_v8_args_parse (args, "pZm", &address, &size, &prot))
    return;

  if (size > 0x7fffffff)
  {
    _resin_v8_throw_ascii_literal (isolate, "invalid size");
    return;
  }

  bool success;
  if (size != 0)
    success = !!resin_try_mprotect (address, size, prot);
  else
    success = true;

  info.GetReturnValue ().Set (success);
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_query_protection)
{
  gpointer address;
  ResinPageProtection prot;

  if (!_resin_v8_args_parse (args, "p", &address))
    return;

  if (!resin_memory_query_protection (address, &prot))
  {
    _resin_v8_throw_ascii_literal (isolate, "failed to query address");
    return;
  }

  info.GetReturnValue ().Set (_resin_v8_page_protection_new (isolate,  prot));
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_patch_code)
{
  gpointer address;
  gsize size;
  ResinMemoryPatchContext pc;
  gboolean success;

  if (!_resin_v8_args_parse (args, "pZF", &address, &size, &pc.apply))
    return;
  pc.has_pending_exception = FALSE;
  pc.core = core;

  success = resin_memory_patch_code (address, size,
      (ResinMemoryPatchApplyFunc) resin_memory_patch_context_apply, &pc);
  if (!success && !pc.has_pending_exception)
    _resin_v8_throw_ascii_literal (isolate, "invalid address");
}

static void
resin_memory_patch_context_apply (gpointer mem,
                                ResinMemoryPatchContext * self)
{
  auto isolate = self->core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto recv = Undefined (isolate);
  Local<Value> argv[] = { _resin_v8_native_pointer_new (mem, self->core) };
  auto result = self->apply->Call (context, recv, G_N_ELEMENTS (argv), argv);
  self->has_pending_exception = result.IsEmpty ();
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_check_code_pointer)
{
  const guint8 * ptr;
  auto exceptor = core->exceptor;
  ResinExceptorScope scope;

  if (!_resin_v8_args_parse (args, "p", &ptr))
    return;

  ptr = (const guint8 *) resin_strip_code_pointer ((gpointer) ptr);

#ifdef HAVE_ARM
  ptr = (const guint8 *) GSIZE_TO_POINTER (GPOINTER_TO_SIZE (ptr) & ~1);
#endif

  resin_ensure_code_readable (ptr, 1);

  if (resin_exceptor_try (exceptor, &scope))
  {
    info.GetReturnValue ().Set (Integer::NewFromUnsigned (isolate, *ptr));
  }

  if (resin_exceptor_catch (exceptor, &scope))
  {
    _resin_v8_throw_native (&scope.exception, core);
  }
}

#ifdef _MSC_VER
# pragma warning (pop)
#endif

RESINJS_DEFINE_FUNCTION (resinjs_memory_alloc_ansi_string)
{
#ifdef HAVE_WINDOWS
  gchar * str;
  if (!_resin_v8_args_parse (args, "s", &str))
    return;
  auto str_ansi = _resin_ansi_string_from_utf8 (str);
  g_free (str);

  auto res = _resin_v8_native_resource_new (str_ansi, strlen (str_ansi), g_free,
      core);
  info.GetReturnValue ().Set (Local<Object>::New (isolate, *res->instance));
#else
  _resin_v8_throw_ascii_literal (isolate,
      "ANSI API is only applicable on Windows");
#endif
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_alloc_utf8_string)
{
  gchar * str;
  if (!_resin_v8_args_parse (args, "s", &str))
    return;

  auto res = _resin_v8_native_resource_new (str, strlen (str), g_free, core);
  info.GetReturnValue ().Set (Local<Object>::New (isolate, *res->instance));
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_alloc_utf16_string)
{
  gchar * str;
  if (!_resin_v8_args_parse (args, "s", &str))
    return;
  glong items_written;
  auto str_utf16 = g_utf8_to_utf16 (str, -1, NULL, &items_written, NULL);
  g_free (str);

  gsize size = (items_written + 1) * sizeof (gunichar2);

  ResinV8NativeResource * res = _resin_v8_native_resource_new (str_utf16, size,
      g_free, core);
  info.GetReturnValue ().Set (Local<Object>::New (isolate, *res->instance));
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_scan)
{
  gpointer address;
  gsize size;
  ResinMatchPattern * pattern;
  Local<Function> on_match, on_error, on_complete;
  if (!_resin_v8_args_parse (args, "pZMF{onMatch,onError,onComplete}", &address,
      &size, &pattern, &on_match, &on_error, &on_complete))
    return;

  ResinMemoryRange range;
  range.base_address = RESIN_ADDRESS (address);
  range.size = size;

  auto ctx = g_slice_new0 (ResinMemoryScanContext);
  ctx->range = range;
  ctx->pattern = pattern;
  ctx->on_match = new Global<Function> (isolate, on_match);
  ctx->on_error = new Global<Function> (isolate, on_error);
  ctx->on_complete = new Global<Function> (isolate, on_complete);
  ctx->core = core;

  _resin_v8_core_pin (core);
  _resin_v8_core_push_job (core, (ResinScriptJobFunc) resin_memory_scan_context_run,
      ctx, (GDestroyNotify) resin_memory_scan_context_free);
}

static void
resin_memory_scan_context_free (ResinMemoryScanContext * self)
{
  auto core = self->core;

  {
    ScriptScope script_scope (core->script);

    delete self->on_match;
    delete self->on_error;
    delete self->on_complete;

    _resin_v8_core_unpin (core);
  }

  resin_match_pattern_unref (self->pattern);

  g_slice_free (ResinMemoryScanContext, self);
}

#ifdef _MSC_VER
# pragma warning (push)
# pragma warning (disable: 4611)
#endif

static void
resin_memory_scan_context_run (ResinMemoryScanContext * self)
{
  auto core = self->core;
  auto exceptor = core->exceptor;
  auto isolate = core->isolate;
  ResinExceptorScope scope;

  if (resin_exceptor_try (exceptor, &scope))
  {
    resin_memory_scan (&self->range, self->pattern,
        (ResinMemoryScanMatchFunc) resin_memory_scan_context_emit_match, self);
  }

  if (resin_exceptor_catch (exceptor, &scope) && self->on_error != nullptr)
  {
    ScriptScope script_scope (core->script);
    auto context = isolate->GetCurrentContext ();

    auto message = resin_exception_details_to_string (&scope.exception);

    auto on_error = Local<Function>::New (isolate, *self->on_error);
    auto recv = Undefined (isolate);
    Local<Value> argv[] = {
      String::NewFromUtf8 (isolate, message).ToLocalChecked ()
    };
    auto result = on_error->Call (context, recv, G_N_ELEMENTS (argv), argv);
    _resin_v8_ignore_result (result);

    g_free (message);
  }

  {
    ScriptScope script_scope (core->script);
    auto context = isolate->GetCurrentContext ();

    auto on_complete (Local<Function>::New (isolate, *self->on_complete));
    auto recv = Undefined (isolate);
    auto result = on_complete->Call (context, recv, 0, nullptr);
    _resin_v8_ignore_result (result);
  }
}

static gboolean
resin_memory_scan_context_emit_match (ResinAddress address,
                                    gsize size,
                                    ResinMemoryScanContext * self)
{
  ScriptScope scope (self->core->script);
  auto isolate = self->core->isolate;
  auto context = isolate->GetCurrentContext ();

  gboolean proceed = TRUE;

  auto on_match = Local<Function>::New (isolate, *self->on_match);
  auto recv = Undefined (isolate);
  Local<Value> argv[] = {
    _resin_v8_native_pointer_new (GSIZE_TO_POINTER (address), self->core),
    Integer::NewFromUnsigned (isolate, size)
  };
  Local<Value> result;
  if (on_match->Call (context, recv, G_N_ELEMENTS (argv), argv)
      .ToLocal (&result) && result->IsString ())
  {
    String::Utf8Value str (isolate, result);
    proceed = strcmp (*str, "stop") != 0;
  }

  return proceed;
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_scan_sync)
{
  if (info.Length () < 3)
  {
    _resin_v8_throw_ascii_literal (isolate, "missing argument");
    return;
  }

  gpointer address;
  gsize size;
  ResinMatchPattern * pattern;
  if (!_resin_v8_args_parse (args, "pZM", &address, &size, &pattern))
    return;

  ResinMemoryRange range;
  range.base_address = RESIN_ADDRESS (address);
  range.size = size;

  ResinMemoryScanSyncContext ctx;
  ctx.matches = Array::New (isolate);
  ctx.core = core;

  ResinExceptorScope scope;

  if (resin_exceptor_try (core->exceptor, &scope))
  {
    resin_memory_scan (&range, pattern, (ResinMemoryScanMatchFunc) resin_append_match,
        &ctx);
  }

  resin_match_pattern_unref (pattern);

  if (resin_exceptor_catch (core->exceptor, &scope))
  {
    _resin_v8_throw_native (&scope.exception, core);
  }
  else
  {
    info.GetReturnValue ().Set (ctx.matches);
  }
}

static gboolean
resin_append_match (ResinAddress address,
                  gsize size,
                  ResinMemoryScanSyncContext * ctx)
{
  ResinV8Core * core = ctx->core;

  auto match = Object::New (core->isolate);
  _resin_v8_object_set_pointer (match, "address", address, core);
  _resin_v8_object_set_uint (match, "size", size, core);
  ctx->matches->Set (core->isolate->GetCurrentContext (),
      ctx->matches->Length (), match).ToChecked ();

  return TRUE;
}

#ifdef _MSC_VER
# pragma warning (pop)
#endif

RESINJS_DEFINE_FUNCTION (resinjs_memory_find_pointers)
{
  GArray * ranges;
  Local<Array> values_value;
  Local<Object> options;
  if (!_resin_v8_args_parse (args, "RA|O?", &ranges, &values_value, &options))
    return;

  auto context = isolate->GetCurrentContext ();

  gsize mask = G_MAXSIZE;
  if (!options.IsEmpty ())
  {
    Local<Value> mask_value;
    if (options->Get (context, _resin_v8_string_new_ascii (isolate, "mask"))
        .ToLocal (&mask_value) && !mask_value->IsUndefined ())
    {
      gpointer mask_ptr;
      if (!_resin_v8_native_pointer_get (mask_value, &mask_ptr, core))
      {
        g_array_free (ranges, TRUE);
        return;
      }

      mask = GPOINTER_TO_SIZE (mask_ptr);
    }
  }

  guint n_values = values_value->Length ();
  gsize * values = g_new (gsize, n_values);
  for (guint i = 0; i != n_values; i++)
  {
    gpointer ptr;
    Local<Value> element;
    if (!values_value->Get (context, i).ToLocal (&element) ||
        !_resin_v8_native_pointer_get (element, &ptr, core))
    {
      g_free (values);
      g_array_free (ranges, TRUE);
      return;
    }

    values[i] = GPOINTER_TO_SIZE (ptr);
  }

  GArray * matches;
  {
    ScriptUnlocker unlocker (core);

    matches = resin_memory_find_pointers ((ResinMemoryRange *) ranges->data,
        ranges->len, values, n_values, GPOINTER_TO_SIZE (mask));
  }

  auto result = Array::New (isolate, matches->len);
  for (guint i = 0; i != matches->len; i++)
  {
    auto match = &g_array_index (matches, ResinPointerMatch, i);

    auto m = Object::New (isolate);
    _resin_v8_object_set_pointer (m, "address", match->address, core);
    _resin_v8_object_set_pointer (m, "value", (ResinAddress) match->value, core);
    result->Set (context, i, m).ToChecked ();
  }

  g_array_free (matches, TRUE);
  g_free (values);
  g_array_free (ranges, TRUE);

  info.GetReturnValue ().Set (result);
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_access_monitor_enable)
{
  GArray * ranges;
  Local<Function> on_access;
  if (!_resin_v8_args_parse (args, "RF{onAccess}", &ranges, &on_access))
    return;

  if (ranges->len == 0)
  {
    _resin_v8_throw_ascii_literal (isolate, "expected one or more ranges");
    g_array_free (ranges, TRUE);
    return;
  }

  if (module->monitor != NULL)
  {
    resin_memory_access_monitor_disable (module->monitor);
    g_object_unref (module->monitor);
    module->monitor = NULL;
  }

  module->monitor = resin_memory_access_monitor_new (
      (ResinMemoryRange *) ranges->data, ranges->len, RESIN_PAGE_RWX, TRUE,
      (ResinMemoryAccessNotify) resin_v8_memory_on_access, module, NULL);

  g_array_free (ranges, TRUE);

  delete module->on_access;
  module->on_access = new Global<Function> (isolate, on_access);

  GError * error = NULL;
  resin_memory_access_monitor_enable (module->monitor, &error);
  if (_resin_v8_maybe_throw (isolate, &error))
  {
    delete module->on_access;
    module->on_access = nullptr;

    g_object_unref (module->monitor);
    module->monitor = NULL;
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_access_monitor_disable)
{
  resin_v8_memory_clear_monitor (module);
}

static void
resin_v8_memory_clear_monitor (ResinV8Memory * self)
{
  if (self->monitor != NULL)
  {
    resin_memory_access_monitor_disable (self->monitor);
    g_object_unref (self->monitor);
    self->monitor = NULL;
  }

  delete self->on_access;
  self->on_access = nullptr;
}

static void
resin_v8_memory_on_access (ResinMemoryAccessMonitor * monitor,
                         const ResinMemoryAccessDetails * details,
                         ResinV8Memory * self)
{
  auto core = self->core;
  auto isolate = core->isolate;
  ScriptScope script_scope (core->script);

  auto d = Object::New (isolate);
  _resin_v8_object_set (d, "threadId", Number::New (isolate, details->thread_id),
      core);
  _resin_v8_object_set_ascii (d, "operation",
      _resin_v8_memory_operation_to_string (details->operation), core);
  _resin_v8_object_set_pointer (d, "from", details->from, core);
  _resin_v8_object_set_pointer (d, "address", details->address, core);

  _resin_v8_object_set_uint (d, "rangeIndex", details->range_index, core);
  _resin_v8_object_set_uint (d, "pageIndex", details->page_index, core);
  _resin_v8_object_set_uint (d, "pagesCompleted", details->pages_completed, core);
  _resin_v8_object_set_uint (d, "pagesTotal", details->pages_total, core);

  auto context = _resin_v8_cpu_context_new_mutable (details->context, core);
  _resin_v8_object_set (d, "context", context, core);

  auto on_access (Local<Function>::New (isolate, *self->on_access));
  Local<Value> argv[] = { d };
  auto result = on_access->Call (isolate->GetCurrentContext (),
      Undefined (isolate), G_N_ELEMENTS (argv), argv);
  (void) result;

  _resin_v8_cpu_context_free_later (new Global<Object> (isolate, context), core);
}
