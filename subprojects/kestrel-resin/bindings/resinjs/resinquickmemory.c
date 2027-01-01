/*
 * Copyright (C) 2020-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2021 Abdelrahman Eid <hot3eed@gmail.com>
 * Copyright (C) 2023 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2025 Kenjiro Ichise <ichise@doranekosystems.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickmemory.h"

#include "resinansi.h"
#include "resinquickmacros.h"

typedef struct _ResinMemoryPatchContext ResinMemoryPatchContext;
typedef struct _ResinMemoryScanContext ResinMemoryScanContext;
typedef struct _ResinMemoryScanSyncContext ResinMemoryScanSyncContext;

struct _ResinMemoryPatchContext
{
  JSValue apply;

  JSContext * ctx;
  ResinQuickCore * core;
};

struct _ResinMemoryScanContext
{
  ResinMemoryRange range;
  ResinMatchPattern * pattern;
  JSValue on_match;
  JSValue on_error;
  JSValue on_complete;
  ResinQuickMatchResult result;

  JSContext * ctx;
  ResinQuickCore * core;
};

struct _ResinMemoryScanSyncContext
{
  JSValue matches;
  uint32_t index;

  JSContext * ctx;
  ResinQuickCore * core;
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
static void resin_memory_scan_context_free (ResinMemoryScanContext * ctx);
static void resin_memory_scan_context_run (ResinMemoryScanContext * self);
static gboolean resin_memory_scan_context_emit_match (ResinAddress address,
    gsize size, ResinMemoryScanContext * self);
RESINJS_DECLARE_FUNCTION (resinjs_memory_scan_sync)
static gboolean resin_append_match (ResinAddress address, gsize size,
    ResinMemoryScanSyncContext * sc);
RESINJS_DECLARE_FUNCTION (resinjs_memory_find_pointers)
static gboolean resin_quick_memory_values_get (JSContext * ctx, JSValueConst val,
    ResinQuickCore * core, gsize ** values, guint * n_values);

RESINJS_DECLARE_FUNCTION (resinjs_memory_access_monitor_enable)
RESINJS_DECLARE_FUNCTION (resinjs_memory_access_monitor_disable)
static void resin_quick_memory_clear_monitor (ResinQuickMemory * self,
    JSContext * ctx);
static void resin_quick_memory_on_access (ResinMemoryAccessMonitor * monitor,
    const ResinMemoryAccessDetails * details, ResinQuickMemory * self);

RESINJS_DECLARE_GETTER (resinjs_memory_access_details_get_thread_id)
RESINJS_DECLARE_GETTER (resinjs_memory_access_details_get_operation)
RESINJS_DECLARE_GETTER (resinjs_memory_access_details_get_from)
RESINJS_DECLARE_GETTER (resinjs_memory_access_details_get_address)
RESINJS_DECLARE_GETTER (resinjs_memory_access_details_get_range_index)
RESINJS_DECLARE_GETTER (resinjs_memory_access_details_get_page_index)
RESINJS_DECLARE_GETTER (resinjs_memory_access_details_get_pages_completed)
RESINJS_DECLARE_GETTER (resinjs_memory_access_details_get_pages_total)

static const JSCFunctionListEntry resinjs_memory_entries[] =
{
  JS_CFUNC_DEF ("_alloc", 0, resinjs_memory_alloc),
  JS_CFUNC_DEF ("copy", 0, resinjs_memory_copy),
  JS_CFUNC_DEF ("protect", 0, resinjs_memory_protect),
  JS_CFUNC_DEF ("queryProtection", 0, resinjs_memory_query_protection),
  JS_CFUNC_DEF ("_patchCode", 0, resinjs_memory_patch_code),
  JS_CFUNC_DEF ("_checkCodePointer", 0, resinjs_memory_check_code_pointer),
  JS_CFUNC_DEF ("allocAnsiString", 0, resinjs_memory_alloc_ansi_string),
  JS_CFUNC_DEF ("allocUtf8String", 0, resinjs_memory_alloc_utf8_string),
  JS_CFUNC_DEF ("allocUtf16String", 0, resinjs_memory_alloc_utf16_string),
  JS_CFUNC_DEF ("_scan", 0, resinjs_memory_scan),
  JS_CFUNC_DEF ("scanSync", 0, resinjs_memory_scan_sync),
  JS_CFUNC_DEF ("findPointers", 0, resinjs_memory_find_pointers),
};

static const JSCFunctionListEntry resinjs_memory_access_monitor_entries[] =
{
  JS_CFUNC_DEF ("enable", 0, resinjs_memory_access_monitor_enable),
  JS_CFUNC_DEF ("disable", 0, resinjs_memory_access_monitor_disable),
};

static const JSClassDef resinjs_memory_access_details_def =
{
  .class_name = "MemoryAccessDetails",
};

static const JSCFunctionListEntry resinjs_memory_access_details_entries[] =
{
  JS_CGETSET_DEF ("threadId", resinjs_memory_access_details_get_thread_id, NULL),
  JS_CGETSET_DEF ("operation", resinjs_memory_access_details_get_operation, NULL),
  JS_CGETSET_DEF ("from", resinjs_memory_access_details_get_from, NULL),
  JS_CGETSET_DEF ("address", resinjs_memory_access_details_get_address, NULL),
  JS_CGETSET_DEF ("rangeIndex", resinjs_memory_access_details_get_range_index,
      NULL),
  JS_CGETSET_DEF ("pageIndex", resinjs_memory_access_details_get_page_index,
      NULL),
  JS_CGETSET_DEF ("pagesCompleted",
      resinjs_memory_access_details_get_pages_completed, NULL),
  JS_CGETSET_DEF ("pagesTotal", resinjs_memory_access_details_get_pages_total,
      NULL),
};

void
_resin_quick_memory_init (ResinQuickMemory * self,
                        JSValue ns,
                        ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue obj, proto;

  self->core = core;
  self->monitor = NULL;
  self->on_access = JS_NULL;

  _resin_quick_core_store_module_data (core, "memory", self);

  obj = JS_NewObject (ctx);
  JS_SetPropertyFunctionList (ctx, obj, resinjs_memory_entries,
      G_N_ELEMENTS (resinjs_memory_entries));
  JS_DefinePropertyValueStr (ctx, ns, "Memory", obj, JS_PROP_C_W_E);

  obj = JS_NewObject (ctx);
  JS_SetPropertyFunctionList (ctx, obj, resinjs_memory_access_monitor_entries,
      G_N_ELEMENTS (resinjs_memory_access_monitor_entries));
  JS_DefinePropertyValueStr (ctx, ns, "MemoryAccessMonitor", obj,
      JS_PROP_C_W_E);

  _resin_quick_create_class (ctx, &resinjs_memory_access_details_def, core,
      &self->memory_access_details_class, &proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_memory_access_details_entries,
      G_N_ELEMENTS (resinjs_memory_access_details_entries));
}

void
_resin_quick_memory_dispose (ResinQuickMemory * self)
{
  resin_quick_memory_clear_monitor (self, self->core->ctx);
}

void
_resin_quick_memory_finalize (ResinQuickMemory * self)
{
}

static ResinQuickMemory *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "memory");
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_alloc)
{
  gsize size, page_size;
  ResinPageProtection prot;
  ResinAddressSpec spec;

  if (!_resin_quick_args_parse (args, "ZmpZ", &size, &prot, &spec.near_address,
      &spec.max_distance))
    return JS_EXCEPTION;

  if (size == 0 || size > 0x7fffffff)
    return _resin_quick_throw_literal (ctx, "invalid size");

  page_size = resin_query_page_size ();

  if (spec.near_address != NULL)
  {
    gpointer result;

    if ((size % page_size) != 0)
    {
      return _resin_quick_throw_literal (ctx,
          "size must be a multiple of page size");
    }

    result = resin_memory_allocate_near (&spec, size, page_size, prot);
    if (result == NULL)
    {
      return _resin_quick_throw_literal (ctx,
          "unable to allocate free page(s) near address");
    }
    if (prot == RESIN_PAGE_NO_ACCESS)
      resin_memory_recommit (result, size, prot);

    return _resin_quick_native_resource_new_from_pages (ctx, result, size, core);
  }
  else
  {
    if ((size % page_size) != 0)
    {
      if ((prot & RESIN_PAGE_EXECUTE) != 0)
      {
        return _resin_quick_throw_literal (ctx,
            "size must be a multiple of page size");
      }

      return _resin_quick_native_resource_new (ctx, g_malloc0 (size), g_free,
          core);
    }
    else
    {
      gpointer result;

      result = resin_memory_allocate (NULL, size, page_size, prot);
      if (prot == RESIN_PAGE_NO_ACCESS)
        resin_memory_recommit (result, size, prot);

      return _resin_quick_native_resource_new_from_pages (ctx, result, size,
          core);
    }
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_copy)
{
  ResinExceptor * exceptor = core->exceptor;
  gpointer destination, source;
  gsize size;
  ResinExceptorScope scope;

  if (!_resin_quick_args_parse (args, "ppZ", &destination, &source, &size))
    return JS_EXCEPTION;

  if (size == 0)
    return JS_UNDEFINED;
  else if (size > 0x7fffffff)
    return _resin_quick_throw_literal (ctx, "invalid size");

  resin_suspend_tag_checks ();

  if (resin_exceptor_try (exceptor, &scope))
  {
    memmove (destination, source, size);
  }

  resin_resume_tag_checks ();

  if (resin_exceptor_catch (exceptor, &scope))
  {
    return _resin_quick_throw_native (ctx, &scope.exception, core);
  }

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_protect)
{
  gpointer address;
  gsize size;
  ResinPageProtection prot;
  gboolean success;

  if (!_resin_quick_args_parse (args, "pZm", &address, &size, &prot))
    return JS_EXCEPTION;

  if (size > 0x7fffffff)
    return _resin_quick_throw_literal (ctx, "invalid size");

  if (size != 0)
    success = resin_try_mprotect (address, size, prot);
  else
    success = TRUE;

  return JS_NewBool (ctx, success);
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_query_protection)
{
  gpointer address;
  ResinPageProtection prot;

  if (!_resin_quick_args_parse (args, "p", &address))
    goto propagate_exception;

  if (!resin_memory_query_protection (address, &prot))
    goto query_failed;

  return _resin_quick_page_protection_new (ctx, prot);

query_failed:
  _resin_quick_throw_literal (ctx, "failed to query address");

propagate_exception:
  return JS_EXCEPTION;
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_patch_code)
{
  gpointer address;
  gsize size;
  ResinMemoryPatchContext pc;
  gboolean success;

  if (!_resin_quick_args_parse (args, "pZF", &address, &size, &pc.apply))
    return JS_EXCEPTION;
  pc.ctx = ctx;
  pc.core = core;

  success = resin_memory_patch_code (address, size,
      (ResinMemoryPatchApplyFunc) resin_memory_patch_context_apply, &pc);
  if (!success)
    return _resin_quick_throw_literal (ctx, "invalid address");

  return JS_UNDEFINED;
}

static void
resin_memory_patch_context_apply (gpointer mem,
                                ResinMemoryPatchContext * self)
{
  JSContext * ctx = self->ctx;
  ResinQuickCore * core = self->core;
  JSValue mem_val;

  mem_val = _resin_quick_native_pointer_new (ctx, mem, core);

  _resin_quick_scope_call_void (self->core->current_scope, self->apply,
      JS_UNDEFINED, 1, &mem_val);

  JS_FreeValue (ctx, mem_val);
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_check_code_pointer)
{
  JSValue result = JS_NULL;
  const guint8 * ptr;
  ResinExceptor * exceptor = core->exceptor;
  ResinExceptorScope scope;

  if (!_resin_quick_args_parse (args, "p", &ptr))
    return JS_EXCEPTION;

  ptr = resin_strip_code_pointer ((gpointer) ptr);

#ifdef HAVE_ARM
  ptr = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (ptr) & ~1);
#endif

  resin_ensure_code_readable (ptr, 1);

  if (resin_exceptor_try (exceptor, &scope))
  {
    result = JS_NewUint32 (ctx, *ptr);
  }

  if (resin_exceptor_catch (exceptor, &scope))
  {
    return _resin_quick_throw_native (ctx, &scope.exception, core);
  }

  return result;
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_alloc_ansi_string)
{
  const gchar * str;
  gchar * str_ansi;

  if (!_resin_ansi_is_supported ())
  {
    return _resin_quick_throw_literal (ctx,
        "ANSI API is only applicable on Windows");
  }

  if (!_resin_quick_args_parse (args, "s", &str))
    return JS_EXCEPTION;

  str_ansi = _resin_ansi_string_from_utf8 (str);

  return _resin_quick_native_resource_new (ctx, str_ansi, g_free, core);
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_alloc_utf8_string)
{
  const gchar * str;

  if (!_resin_quick_args_parse (args, "s", &str))
    return JS_EXCEPTION;

  return _resin_quick_native_resource_new (ctx, g_strdup (str), g_free, core);
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_alloc_utf16_string)
{
  const gchar * str;
  gunichar2 * str_utf16;

  if (!_resin_quick_args_parse (args, "s", &str))
    return JS_EXCEPTION;

  str_utf16 = g_utf8_to_utf16 (str, -1, NULL, NULL, NULL);

  return _resin_quick_native_resource_new (ctx, str_utf16, g_free, core);
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_scan)
{
  gpointer address;
  gsize size;
  ResinMemoryScanContext sc;

  if (!_resin_quick_args_parse (args, "pZMF{onMatch,onError,onComplete}",
      &address, &size, &sc.pattern, &sc.on_match, &sc.on_error,
      &sc.on_complete))
    return JS_EXCEPTION;

  sc.range.base_address = RESIN_ADDRESS (address);
  sc.range.size = size;

  resin_match_pattern_ref (sc.pattern);

  JS_DupValue (ctx, sc.on_match);
  JS_DupValue (ctx, sc.on_error);
  JS_DupValue (ctx, sc.on_complete);

  sc.result = RESIN_QUICK_MATCH_CONTINUE;

  sc.ctx = ctx;
  sc.core = core;

  _resin_quick_core_pin (core);
  _resin_quick_core_push_job (core,
      (ResinScriptJobFunc) resin_memory_scan_context_run,
      g_slice_dup (ResinMemoryScanContext, &sc),
      (GDestroyNotify) resin_memory_scan_context_free);

  return JS_UNDEFINED;
}

static void
resin_memory_scan_context_free (ResinMemoryScanContext * self)
{
  JSContext * ctx = self->ctx;
  ResinQuickCore * core = self->core;
  ResinQuickScope scope;

  _resin_quick_scope_enter (&scope, core);

  JS_FreeValue (ctx, self->on_match);
  JS_FreeValue (ctx, self->on_error);
  JS_FreeValue (ctx, self->on_complete);

  _resin_quick_core_unpin (core);
  _resin_quick_scope_leave (&scope);

  resin_match_pattern_unref (self->pattern);

  g_slice_free (ResinMemoryScanContext, self);
}

static void
resin_memory_scan_context_run (ResinMemoryScanContext * self)
{
  JSContext * ctx = self->ctx;
  ResinQuickCore * core = self->core;
  ResinExceptor * exceptor = core->exceptor;
  ResinExceptorScope exceptor_scope;
  ResinQuickScope script_scope;

  if (resin_exceptor_try (exceptor, &exceptor_scope))
  {
    resin_memory_scan (&self->range, self->pattern,
        (ResinMemoryScanMatchFunc) resin_memory_scan_context_emit_match, self);
  }

  _resin_quick_scope_enter (&script_scope, core);

  if (resin_exceptor_catch (exceptor, &exceptor_scope))
  {
    if (!JS_IsNull (self->on_error))
    {
      gchar * message;
      JSValue message_val;

      message = resin_exception_details_to_string (&exceptor_scope.exception);
      message_val = JS_NewString (ctx, message);
      g_free (message);

      _resin_quick_scope_call_void (&script_scope, self->on_error, JS_UNDEFINED,
          1, &message_val);
    }
  }

  if (self->result != RESIN_QUICK_MATCH_ERROR)
  {
    _resin_quick_scope_call_void (&script_scope, self->on_complete, JS_UNDEFINED,
        0, NULL);
  }

  _resin_quick_scope_leave (&script_scope);
}

static gboolean
resin_memory_scan_context_emit_match (ResinAddress address,
                                    gsize size,
                                    ResinMemoryScanContext * self)
{
  gboolean proceed;
  JSContext * ctx = self->ctx;
  ResinQuickCore * core = self->core;
  ResinQuickScope scope;
  JSValue argv[2];
  JSValue result;

  _resin_quick_scope_enter (&scope, core);

  argv[0] = _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (address),
      core);
  argv[1] = JS_NewUint32 (ctx, size);

  result = _resin_quick_scope_call (&scope, self->on_match, JS_UNDEFINED,
      G_N_ELEMENTS (argv), argv);

  JS_FreeValue (ctx, argv[0]);

  proceed = _resin_quick_process_match_result (ctx, &result, &self->result);

  _resin_quick_scope_leave (&scope);

  return proceed;
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_scan_sync)
{
  JSValue result;
  gpointer address;
  gsize size;
  ResinMatchPattern * pattern;
  ResinMemoryRange range;
  ResinExceptorScope scope;

  if (!_resin_quick_args_parse (args, "pZM", &address, &size, &pattern))
    return JS_EXCEPTION;

  range.base_address = RESIN_ADDRESS (address);
  range.size = size;

  result = JS_NewArray (ctx);

  if (resin_exceptor_try (core->exceptor, &scope))
  {
    ResinMemoryScanSyncContext sc;

    sc.matches = result;
    sc.index = 0;

    sc.ctx = ctx;
    sc.core = core;

    resin_memory_scan (&range, pattern, (ResinMemoryScanMatchFunc) resin_append_match,
        &sc);
  }

  if (resin_exceptor_catch (core->exceptor, &scope))
  {
    JS_FreeValue (ctx, result);
    result = _resin_quick_throw_native (ctx, &scope.exception, core);
  }

  return result;
}

static gboolean
resin_append_match (ResinAddress address,
                  gsize size,
                  ResinMemoryScanSyncContext * sc)
{
  JSContext * ctx = sc->ctx;
  ResinQuickCore * core = sc->core;
  JSValue m;

  m = JS_NewObject (ctx);
  JS_DefinePropertyValue (ctx, m, RESIN_QUICK_CORE_ATOM (core, address),
      _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (address), core),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, m, RESIN_QUICK_CORE_ATOM (core, size),
      JS_NewUint32 (ctx, size),
      JS_PROP_C_W_E);

  JS_DefinePropertyValueUint32 (ctx, sc->matches, sc->index, m, JS_PROP_C_W_E);
  sc->index++;

  return TRUE;
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_find_pointers)
{
  JSValue result;
  GArray * ranges;
  JSValue values_value;
  JSValue options = JS_NULL;
  gsize mask = G_MAXSIZE;
  gsize * values;
  guint n_values, i;
  GArray * matches;

  if (!_resin_quick_args_parse (args, "RA|O?", &ranges, &values_value, &options))
    return JS_EXCEPTION;

  if (!JS_IsNull (options))
  {
    JSValue mask_value = JS_GetPropertyStr (ctx, options, "mask");
    gpointer mask_ptr;

    if (JS_IsException (mask_value))
      return JS_EXCEPTION;

    if (!JS_IsUndefined (mask_value))
    {
      if (!_resin_quick_native_pointer_get (ctx, mask_value, core, &mask_ptr))
      {
        JS_FreeValue (ctx, mask_value);
        return JS_EXCEPTION;
      }

      mask = GPOINTER_TO_SIZE (mask_ptr);
    }

    JS_FreeValue (ctx, mask_value);
  }

  if (!resin_quick_memory_values_get (ctx, values_value, core, &values,
      &n_values))
    return JS_EXCEPTION;

  {
    ResinQuickScope scope = RESIN_QUICK_SCOPE_INIT (core);

    _resin_quick_scope_suspend (&scope);

    matches = resin_memory_find_pointers ((ResinMemoryRange *) ranges->data,
        ranges->len, values, n_values, GPOINTER_TO_SIZE (mask));

    _resin_quick_scope_resume (&scope);
  }

  result = JS_NewArray (ctx);

  for (i = 0; i != matches->len; i++)
  {
    ResinPointerMatch * match = &g_array_index (matches, ResinPointerMatch, i);
    JSValue m = JS_NewObject (ctx);

    JS_DefinePropertyValue (ctx, m, RESIN_QUICK_CORE_ATOM (core, address),
        _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (match->address),
            core),
        JS_PROP_C_W_E);
    JS_DefinePropertyValue (ctx, m, RESIN_QUICK_CORE_ATOM (core, value),
        _resin_quick_native_pointer_new (ctx, GSIZE_TO_POINTER (match->value),
            core),
        JS_PROP_C_W_E);

    JS_DefinePropertyValueUint32 (ctx, result, i, m, JS_PROP_C_W_E);
  }

  g_array_free (matches, TRUE);
  g_free (values);

  return result;
}

static gboolean
resin_quick_memory_values_get (JSContext * ctx,
                             JSValueConst val,
                             ResinQuickCore * core,
                             gsize ** values,
                             guint * n_values)
{
  gsize * result;
  guint n, i;
  JSValue element = JS_NULL;

  if (!_resin_quick_array_get_length (ctx, val, core, &n))
    return FALSE;

  result = g_new (gsize, n);

  for (i = 0; i != n; i++)
  {
    gpointer ptr;

    element = JS_GetPropertyUint32 (ctx, val, i);
    if (JS_IsException (element))
      goto propagate_exception;

    if (!_resin_quick_native_pointer_get (ctx, element, core, &ptr))
      goto propagate_exception;

    result[i] = GPOINTER_TO_SIZE (ptr);

    JS_FreeValue (ctx, element);
    element = JS_NULL;
  }

  *values = result;
  *n_values = n;

  return TRUE;

propagate_exception:
  {
    JS_FreeValue (ctx, element);
    g_free (result);

    return FALSE;
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_access_monitor_enable)
{
  ResinQuickMemory * self;
  GArray * ranges;
  JSValue on_access;
  GError * error;

  self = resinjs_get_parent_module (core);

  if (!_resin_quick_args_parse (args, "RF{onAccess}", &ranges, &on_access))
    return JS_EXCEPTION;

  if (ranges->len == 0)
    return _resin_quick_throw_literal (ctx, "expected one or more ranges");

  resin_quick_memory_clear_monitor (self, ctx);

  self->on_access = JS_DupValue (ctx, on_access);
  self->monitor = resin_memory_access_monitor_new (
      (ResinMemoryRange *) ranges->data, ranges->len, RESIN_PAGE_RWX, TRUE,
      (ResinMemoryAccessNotify) resin_quick_memory_on_access, self, NULL);

  if (!resin_memory_access_monitor_enable (self->monitor, &error))
  {
    _resin_quick_throw_error (ctx, &error);

    resin_quick_memory_clear_monitor (self, ctx);

    return JS_EXCEPTION;
  }

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_memory_access_monitor_disable)
{
  ResinQuickMemory * self = resinjs_get_parent_module (core);

  resin_quick_memory_clear_monitor (self, ctx);

  return JS_UNDEFINED;
}

static void
resin_quick_memory_clear_monitor (ResinQuickMemory * self,
                                JSContext * ctx)
{
  if (self->monitor != NULL)
  {
    resin_memory_access_monitor_disable (self->monitor);
    g_object_unref (self->monitor);
    self->monitor = NULL;
  }

  if (!JS_IsNull (self->on_access))
  {
    JS_FreeValue (ctx, self->on_access);
    self->on_access = JS_NULL;
  }
}

static void
resin_quick_memory_on_access (ResinMemoryAccessMonitor * monitor,
                            const ResinMemoryAccessDetails * details,
                            ResinQuickMemory * self)
{
  ResinQuickCore * core = self->core;
  JSContext * ctx = core->ctx;
  ResinQuickScope scope;
  JSValue d;
  ResinQuickCpuContext * cpu_context;

  _resin_quick_scope_enter (&scope, core);

  d = JS_NewObjectClass (ctx, self->memory_access_details_class);
  JS_SetOpaque (d, (void *) details);

  JS_DefinePropertyValue (ctx, d, RESIN_QUICK_CORE_ATOM (core, context),
      _resin_quick_cpu_context_new (ctx, details->context,
          RESIN_CPU_CONTEXT_READWRITE, core, &cpu_context),
      JS_PROP_C_W_E);

  _resin_quick_scope_call_void (&scope, self->on_access, JS_UNDEFINED, 1, &d);

  _resin_quick_cpu_context_make_read_only (cpu_context);

  JS_SetOpaque (d, NULL);
  JS_FreeValue (ctx, d);

  _resin_quick_scope_leave (&scope);
}

static gboolean
resin_quick_memory_access_details_get (JSContext * ctx,
                                     JSValueConst val,
                                     ResinQuickCore * core,
                                     const ResinMemoryAccessDetails ** details)
{
  const ResinMemoryAccessDetails * d;

  if (!_resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->memory_access_details_class, core,
      (gpointer *) &d))
    return FALSE;

  if (d == NULL)
  {
    _resin_quick_throw_literal (ctx, "invalid operation");
    return FALSE;
  }

  *details = d;
  return TRUE;
}

RESINJS_DEFINE_GETTER (resinjs_memory_access_details_get_thread_id)
{
  const ResinMemoryAccessDetails * details;

  if (!resin_quick_memory_access_details_get (ctx, this_val, core, &details))
    return JS_EXCEPTION;

  return JS_NewInt64 (ctx, details->thread_id);
}

RESINJS_DEFINE_GETTER (resinjs_memory_access_details_get_operation)
{
  const ResinMemoryAccessDetails * details;

  if (!resin_quick_memory_access_details_get (ctx, this_val, core, &details))
    return JS_EXCEPTION;

  return _resin_quick_memory_operation_new (ctx, details->operation);
}

RESINJS_DEFINE_GETTER (resinjs_memory_access_details_get_from)
{
  const ResinMemoryAccessDetails * details;

  if (!resin_quick_memory_access_details_get (ctx, this_val, core, &details))
    return JS_EXCEPTION;

  return _resin_quick_native_pointer_new (ctx, details->from, core);
}

RESINJS_DEFINE_GETTER (resinjs_memory_access_details_get_address)
{
  const ResinMemoryAccessDetails * details;

  if (!resin_quick_memory_access_details_get (ctx, this_val, core, &details))
    return JS_EXCEPTION;

  return _resin_quick_native_pointer_new (ctx, details->address, core);
}

RESINJS_DEFINE_GETTER (resinjs_memory_access_details_get_range_index)
{
  const ResinMemoryAccessDetails * details;

  if (!resin_quick_memory_access_details_get (ctx, this_val, core, &details))
    return JS_EXCEPTION;

  return JS_NewUint32 (ctx, details->range_index);
}

RESINJS_DEFINE_GETTER (resinjs_memory_access_details_get_page_index)
{
  const ResinMemoryAccessDetails * details;

  if (!resin_quick_memory_access_details_get (ctx, this_val, core, &details))
    return JS_EXCEPTION;

  return JS_NewUint32 (ctx, details->page_index);
}

RESINJS_DEFINE_GETTER (resinjs_memory_access_details_get_pages_completed)
{
  const ResinMemoryAccessDetails * details;

  if (!resin_quick_memory_access_details_get (ctx, this_val, core, &details))
    return JS_EXCEPTION;

  return JS_NewUint32 (ctx, details->pages_completed);
}

RESINJS_DEFINE_GETTER (resinjs_memory_access_details_get_pages_total)
{
  const ResinMemoryAccessDetails * details;

  if (!resin_quick_memory_access_details_get (ctx, this_val, core, &details))
    return JS_EXCEPTION;

  return JS_NewUint32 (ctx, details->pages_total);
}
