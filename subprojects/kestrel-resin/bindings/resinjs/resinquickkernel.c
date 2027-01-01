/*
 * Copyright (C) 2016-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2018-2019 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2021 Abdelrahman Eid <hot3eed@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickkernel.h"

#include "resinquickmacros.h"

typedef guint ResinMemoryValueType;
typedef struct _ResinKernelScanContext ResinKernelScanContext;
typedef struct _ResinMemoryScanSyncContext ResinMemoryScanSyncContext;
typedef struct _ResinQuickEnumerateContext ResinQuickEnumerateContext;

enum _ResinMemoryValueType
{
  RESIN_MEMORY_VALUE_S8,
  RESIN_MEMORY_VALUE_U8,
  RESIN_MEMORY_VALUE_S16,
  RESIN_MEMORY_VALUE_U16,
  RESIN_MEMORY_VALUE_S32,
  RESIN_MEMORY_VALUE_U32,
  RESIN_MEMORY_VALUE_S64,
  RESIN_MEMORY_VALUE_U64,
  RESIN_MEMORY_VALUE_LONG,
  RESIN_MEMORY_VALUE_ULONG,
  RESIN_MEMORY_VALUE_FLOAT,
  RESIN_MEMORY_VALUE_DOUBLE,
  RESIN_MEMORY_VALUE_BYTE_ARRAY,
  RESIN_MEMORY_VALUE_C_STRING,
  RESIN_MEMORY_VALUE_UTF8_STRING,
  RESIN_MEMORY_VALUE_UTF16_STRING
};

struct _ResinKernelScanContext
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

struct _ResinQuickEnumerateContext
{
  JSValue elements;
  guint n;

  JSContext * ctx;
  ResinQuickCore * core;
};

RESINJS_DECLARE_GETTER (resinjs_kernel_get_available)
RESINJS_DECLARE_GETTER (resinjs_kernel_get_base)
RESINJS_DECLARE_SETTER (resinjs_kernel_set_base)
RESINJS_DECLARE_FUNCTION (resinjs_kernel_enumerate_modules)
static gboolean resin_emit_module (const ResinKernelModuleDetails * details,
    ResinQuickEnumerateContext * ec);
static JSValue resin_parse_module_details (JSContext * ctx,
    const ResinKernelModuleDetails * details, ResinQuickCore * core);
RESINJS_DECLARE_FUNCTION (resinjs_kernel_enumerate_ranges)
static gboolean resin_emit_range (const ResinRangeDetails * details,
    ResinQuickEnumerateContext * ec);
static JSValue resin_parse_range_details (JSContext * ctx,
    const ResinRangeDetails * details, ResinQuickCore * core);
RESINJS_DECLARE_FUNCTION (resinjs_kernel_enumerate_module_ranges)
static gboolean resin_emit_module_range (
    const ResinKernelModuleRangeDetails * details, ResinQuickEnumerateContext * ec);
static JSValue resin_parse_module_range_details (JSContext * ctx,
    const ResinKernelModuleRangeDetails * details, ResinQuickCore * core);
RESINJS_DECLARE_FUNCTION (resinjs_kernel_alloc)
RESINJS_DECLARE_FUNCTION (resinjs_kernel_protect)

static JSValue resin_quick_kernel_read (JSContext * ctx, ResinMemoryValueType type,
    ResinQuickArgs * args, ResinQuickCore * core);
static JSValue resin_quick_kernel_write (JSContext * ctx, ResinMemoryValueType type,
    ResinQuickArgs * args, ResinQuickCore * core);

#define RESINJS_DEFINE_MEMORY_READ(T) \
    RESINJS_DEFINE_FUNCTION (resinjs_kernel_read_##T) \
    { \
      return resin_quick_kernel_read (ctx, RESIN_MEMORY_VALUE_##T, args, core); \
    }
#define RESINJS_DEFINE_MEMORY_WRITE(T) \
    RESINJS_DEFINE_FUNCTION (resinjs_kernel_write_##T) \
    { \
      return resin_quick_kernel_write (ctx, RESIN_MEMORY_VALUE_##T, args, core); \
    }
#define RESINJS_DEFINE_MEMORY_READ_WRITE(T) \
    RESINJS_DEFINE_MEMORY_READ (T); \
    RESINJS_DEFINE_MEMORY_WRITE (T)

#define RESINJS_EXPORT_MEMORY_READ(N, T) \
    JS_CFUNC_DEF ("read" N, 0, resinjs_kernel_read_##T)
#define RESINJS_EXPORT_MEMORY_WRITE(N, T) \
    JS_CFUNC_DEF ("write" N, 0, resinjs_kernel_write_##T)
#define RESINJS_EXPORT_MEMORY_READ_WRITE(N, T) \
    RESINJS_EXPORT_MEMORY_READ (N, T), \
    RESINJS_EXPORT_MEMORY_WRITE (N, T)

RESINJS_DEFINE_MEMORY_READ_WRITE (S8)
RESINJS_DEFINE_MEMORY_READ_WRITE (U8)
RESINJS_DEFINE_MEMORY_READ_WRITE (S16)
RESINJS_DEFINE_MEMORY_READ_WRITE (U16)
RESINJS_DEFINE_MEMORY_READ_WRITE (S32)
RESINJS_DEFINE_MEMORY_READ_WRITE (U32)
RESINJS_DEFINE_MEMORY_READ_WRITE (S64)
RESINJS_DEFINE_MEMORY_READ_WRITE (U64)
RESINJS_DEFINE_MEMORY_READ_WRITE (LONG)
RESINJS_DEFINE_MEMORY_READ_WRITE (ULONG)
RESINJS_DEFINE_MEMORY_READ_WRITE (FLOAT)
RESINJS_DEFINE_MEMORY_READ_WRITE (DOUBLE)
RESINJS_DEFINE_MEMORY_READ_WRITE (BYTE_ARRAY)
RESINJS_DEFINE_MEMORY_READ (C_STRING)
RESINJS_DEFINE_MEMORY_READ_WRITE (UTF8_STRING)
RESINJS_DEFINE_MEMORY_READ_WRITE (UTF16_STRING)

RESINJS_DECLARE_FUNCTION (resinjs_kernel_scan)
static void resin_kernel_scan_context_free (ResinKernelScanContext * ctx);
static void resin_kernel_scan_context_run (ResinKernelScanContext * self);
static gboolean resin_kernel_scan_context_emit_match (ResinAddress address,
    gsize size, ResinKernelScanContext * self);
RESINJS_DECLARE_FUNCTION (resinjs_kernel_scan_sync)
static gboolean resin_append_match (ResinAddress address, gsize size,
    ResinMemoryScanSyncContext * sc);

static void resin_quick_enumerate_context_begin (ResinQuickEnumerateContext * ec,
    ResinQuickCore * core);
static JSValue resin_quick_enumerate_context_end (ResinQuickEnumerateContext * ec);
static gboolean resin_quick_enumerate_context_collect (
    ResinQuickEnumerateContext * ec, JSValue element);

static gboolean resin_quick_kernel_check_api_available (JSContext * ctx);

static const JSCFunctionListEntry resinjs_kernel_entries[] =
{
  JS_CGETSET_DEF ("available", resinjs_kernel_get_available, NULL),
  JS_CGETSET_DEF ("base", resinjs_kernel_get_base, resinjs_kernel_set_base),

  JS_CFUNC_DEF ("enumerateModules", 0, resinjs_kernel_enumerate_modules),
  JS_CFUNC_DEF ("_enumerateRanges", 0, resinjs_kernel_enumerate_ranges),
  JS_CFUNC_DEF ("enumerateModuleRanges", 0,
      resinjs_kernel_enumerate_module_ranges),
  JS_CFUNC_DEF ("alloc", 0, resinjs_kernel_alloc),
  JS_CFUNC_DEF ("protect", 0, resinjs_kernel_protect),

  RESINJS_EXPORT_MEMORY_READ_WRITE ("S8", S8),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("U8", U8),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("S16", S16),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("U16", U16),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("S32", S32),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("U32", U32),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("S64", S64),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("U64", U64),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("Short", S16),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("UShort", U16),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("Int", S32),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("UInt", U32),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("Long", LONG),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("ULong", ULONG),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("Float", FLOAT),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("Double", DOUBLE),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("ByteArray", BYTE_ARRAY),
  RESINJS_EXPORT_MEMORY_READ ("CString", C_STRING),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("Utf8String", UTF8_STRING),
  RESINJS_EXPORT_MEMORY_READ_WRITE ("Utf16String", UTF16_STRING),

  JS_CFUNC_DEF ("_scan", 0, resinjs_kernel_scan),
  JS_CFUNC_DEF ("scanSync", 0, resinjs_kernel_scan_sync),
};

void
_resin_quick_kernel_init (ResinQuickKernel * self,
                        JSValue ns,
                        ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue obj;

  self->core = core;

  obj = JS_NewObject (ctx);
  JS_SetPropertyFunctionList (ctx, obj, resinjs_kernel_entries,
      G_N_ELEMENTS (resinjs_kernel_entries));
  JS_DefinePropertyValueStr (ctx, obj, "pageSize",
      JS_NewInt32 (ctx, resin_kernel_query_page_size ()), JS_PROP_C_W_E);
  JS_DefinePropertyValueStr (ctx, ns, "Kernel", obj, JS_PROP_C_W_E);
}

void
_resin_quick_kernel_dispose (ResinQuickKernel * self)
{
}

void
_resin_quick_kernel_finalize (ResinQuickKernel * self)
{
}

RESINJS_DEFINE_GETTER (resinjs_kernel_get_available)
{
  return JS_NewBool (ctx, resin_kernel_api_is_available ());
}

RESINJS_DEFINE_GETTER (resinjs_kernel_get_base)
{
  ResinAddress address;

  if (!resin_quick_kernel_check_api_available (ctx))
    return JS_EXCEPTION;

  address = resin_kernel_find_base_address ();

  return _resin_quick_uint64_new (ctx, address, core);
}

RESINJS_DEFINE_SETTER (resinjs_kernel_set_base)
{
  ResinAddress address;

  if (!resin_quick_kernel_check_api_available (ctx))
    return JS_EXCEPTION;

  if (!_resin_quick_uint64_get (ctx, val, core, &address))
    return JS_EXCEPTION;

  resin_kernel_set_base_address (address);

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_kernel_enumerate_modules)
{
  ResinQuickEnumerateContext ec;

  if (!resin_quick_kernel_check_api_available (ctx))
    return JS_EXCEPTION;

  resin_quick_enumerate_context_begin (&ec, core);

  resin_kernel_enumerate_modules ((ResinFoundKernelModuleFunc) resin_emit_module,
      &ec);

  return resin_quick_enumerate_context_end (&ec);
}

static gboolean
resin_emit_module (const ResinKernelModuleDetails * details,
                 ResinQuickEnumerateContext * ec)
{
  return resin_quick_enumerate_context_collect (ec,
      resin_parse_module_details (ec->ctx, details, ec->core));
}

static JSValue
resin_parse_module_details (JSContext * ctx,
                          const ResinKernelModuleDetails * details,
                          ResinQuickCore * core)
{
  JSValue m = JS_NewObject (ctx);

  JS_DefinePropertyValue (ctx, m,
      RESIN_QUICK_CORE_ATOM (core, name),
      JS_NewString (ctx, details->name),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, m,
      RESIN_QUICK_CORE_ATOM (core, base),
      _resin_quick_uint64_new (ctx, details->range->base_address, core),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, m,
      RESIN_QUICK_CORE_ATOM (core, size),
      JS_NewInt64 (ctx, details->range->size),
      JS_PROP_C_W_E);

  return m;
}

RESINJS_DEFINE_FUNCTION (resinjs_kernel_enumerate_ranges)
{
  ResinPageProtection prot;
  ResinQuickEnumerateContext ec;

  if (!resin_quick_kernel_check_api_available (ctx))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "m", &prot))
    return JS_EXCEPTION;

  resin_quick_enumerate_context_begin (&ec, core);

  resin_kernel_enumerate_ranges (prot, (ResinFoundRangeFunc) resin_emit_range, &ec);

  return resin_quick_enumerate_context_end (&ec);
}

static gboolean
resin_emit_range (const ResinRangeDetails * details,
                ResinQuickEnumerateContext * ec)
{
  return resin_quick_enumerate_context_collect (ec,
      resin_parse_range_details (ec->ctx, details, ec->core));
}

static JSValue
resin_parse_range_details (JSContext * ctx,
                         const ResinRangeDetails * details,
                         ResinQuickCore * core)
{
  JSValue r = JS_NewObject (ctx);

  JS_DefinePropertyValue (ctx, r,
      RESIN_QUICK_CORE_ATOM (core, base),
      _resin_quick_uint64_new (ctx, details->range->base_address, core),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, r,
      RESIN_QUICK_CORE_ATOM (core, size),
      JS_NewInt64 (ctx, details->range->size),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, r,
      RESIN_QUICK_CORE_ATOM (core, protection),
      _resin_quick_page_protection_new (ctx, details->protection),
      JS_PROP_C_W_E);

  return r;
}

RESINJS_DEFINE_FUNCTION (resinjs_kernel_enumerate_module_ranges)
{
  const gchar * module_name;
  ResinPageProtection prot;
  ResinQuickEnumerateContext ec;

  if (!resin_quick_kernel_check_api_available (ctx))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "s?m", &module_name, &prot))
    return JS_EXCEPTION;

  resin_quick_enumerate_context_begin (&ec, core);

  resin_kernel_enumerate_module_ranges (
      (module_name == NULL) ? "Kernel" : module_name, prot,
      (ResinFoundKernelModuleRangeFunc) resin_emit_module_range, &ec);

  return resin_quick_enumerate_context_end (&ec);
}

static gboolean
resin_emit_module_range (const ResinKernelModuleRangeDetails * details,
                       ResinQuickEnumerateContext * ec)
{
  return resin_quick_enumerate_context_collect (ec,
      resin_parse_module_range_details (ec->ctx, details, ec->core));
}

static JSValue
resin_parse_module_range_details (JSContext * ctx,
                                const ResinKernelModuleRangeDetails * details,
                                ResinQuickCore * core)
{
  JSValue r = JS_NewObject (ctx);

  JS_DefinePropertyValue (ctx, r,
      RESIN_QUICK_CORE_ATOM (core, name),
      JS_NewString (ctx, details->name),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, r,
      RESIN_QUICK_CORE_ATOM (core, base),
      _resin_quick_uint64_new (ctx, details->address, core),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, r,
      RESIN_QUICK_CORE_ATOM (core, size),
      JS_NewInt64 (ctx, details->size),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, r,
      RESIN_QUICK_CORE_ATOM (core, protection),
      _resin_quick_page_protection_new (ctx, details->protection),
      JS_PROP_C_W_E);

  return r;
}

RESINJS_DEFINE_FUNCTION (resinjs_kernel_alloc)
{
  ResinAddress address;
  gsize size, page_size;
  guint n_pages;

  if (!resin_quick_kernel_check_api_available (ctx))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "Z", &size))
    return JS_EXCEPTION;

  if (size == 0 || size > 0x7fffffff)
    return _resin_quick_throw_literal (ctx, "invalid size");

  page_size = resin_kernel_query_page_size ();
  n_pages = ((size + page_size - 1) & ~(page_size - 1)) / page_size;

  address = resin_kernel_alloc_n_pages (n_pages);

  return _resin_quick_kernel_resource_new (ctx, address, resin_kernel_free_pages,
      core);
}

RESINJS_DEFINE_FUNCTION (resinjs_kernel_protect)
{
  ResinAddress address;
  gsize size;
  ResinPageProtection prot;
  gboolean success;

  if (!resin_quick_kernel_check_api_available (ctx))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "QZm", &address, &size, &prot))
    return JS_EXCEPTION;

  if (size > 0x7fffffff)
    return _resin_quick_throw_literal (ctx, "invalid size");

  if (size != 0)
    success = resin_kernel_try_mprotect (address, size, prot);
  else
    success = TRUE;

  return JS_NewBool (ctx, success);
}

static JSValue
resin_quick_kernel_read (JSContext * ctx,
                       ResinMemoryValueType type,
                       ResinQuickArgs * args,
                       ResinQuickCore * core)
{
  JSValue result = JS_NULL;
  ResinAddress address;
  gssize length;
  gpointer data = NULL;
  const gchar * end;

  if (!resin_quick_kernel_check_api_available (ctx))
    goto propagate_exception;

  switch (type)
  {
    case RESIN_MEMORY_VALUE_BYTE_ARRAY:
    case RESIN_MEMORY_VALUE_C_STRING:
    case RESIN_MEMORY_VALUE_UTF8_STRING:
    case RESIN_MEMORY_VALUE_UTF16_STRING:
      if (!_resin_quick_args_parse (args, "QZ", &address, &length))
        goto propagate_exception;
      break;
    default:
      if (!_resin_quick_args_parse (args, "Q", &address))
        goto propagate_exception;
      length = 0;
      break;
  }

  if (address == 0)
    goto beach;

  if (length == 0)
  {
    switch (type)
    {
      case RESIN_MEMORY_VALUE_S8:
      case RESIN_MEMORY_VALUE_U8:
        length = 1;
        break;
      case RESIN_MEMORY_VALUE_S16:
      case RESIN_MEMORY_VALUE_U16:
        length = 2;
        break;
      case RESIN_MEMORY_VALUE_S32:
      case RESIN_MEMORY_VALUE_U32:
      case RESIN_MEMORY_VALUE_FLOAT:
        length = 4;
        break;
      case RESIN_MEMORY_VALUE_S64:
      case RESIN_MEMORY_VALUE_U64:
      case RESIN_MEMORY_VALUE_LONG:
      case RESIN_MEMORY_VALUE_ULONG:
      case RESIN_MEMORY_VALUE_DOUBLE:
        length = 8;
        break;
      default:
        break;
    }
  }

  if (length > 0)
  {
    gsize n_bytes_read;

    data = resin_kernel_read (address, length, &n_bytes_read);
    if (data == NULL)
      goto invalid_address;

    switch (type)
    {
      case RESIN_MEMORY_VALUE_S8:
        result = JS_NewInt32 (ctx, *((gint8 *) data));
        break;
      case RESIN_MEMORY_VALUE_U8:
        result = JS_NewInt32 (ctx, *((guint8 *) data));
        break;
      case RESIN_MEMORY_VALUE_S16:
        result = JS_NewInt32 (ctx, *((gint16 *) data));
        break;
      case RESIN_MEMORY_VALUE_U16:
        result = JS_NewInt32 (ctx, *((guint16 *) data));
        break;
      case RESIN_MEMORY_VALUE_S32:
        result = JS_NewInt32 (ctx, *((gint32 *) data));
        break;
      case RESIN_MEMORY_VALUE_U32:
        result = JS_NewInt32 (ctx, *((guint32 *) data));
        break;
      case RESIN_MEMORY_VALUE_S64:
        result = _resin_quick_int64_new (ctx, *((gint64 *) data), core);
        break;
      case RESIN_MEMORY_VALUE_U64:
        result = _resin_quick_uint64_new (ctx, *((guint64 *) data), core);
        break;
      case RESIN_MEMORY_VALUE_LONG:
        result = _resin_quick_int64_new (ctx, *((glong *) data), core);
        break;
      case RESIN_MEMORY_VALUE_ULONG:
        result = _resin_quick_uint64_new (ctx, *((gulong *) data), core);
        break;
      case RESIN_MEMORY_VALUE_FLOAT:
        result = JS_NewFloat64 (ctx, *((gfloat *) data));
        break;
      case RESIN_MEMORY_VALUE_DOUBLE:
        result = JS_NewFloat64 (ctx, *((gdouble *) data));
        break;
      case RESIN_MEMORY_VALUE_BYTE_ARRAY:
      {
        uint8_t * buf = g_steal_pointer (&data);

        result = JS_NewArrayBuffer (ctx, buf, n_bytes_read,
            _resin_quick_array_buffer_free, buf, FALSE);

        break;
      }
      case RESIN_MEMORY_VALUE_C_STRING:
      {
        gchar * str;

        str = g_utf8_make_valid (data, n_bytes_read);
        result = JS_NewString (ctx, str);
        g_free (str);

        break;
      }
      case RESIN_MEMORY_VALUE_UTF8_STRING:
      {
        gchar * slice;

        if (!g_utf8_validate (data, n_bytes_read, &end))
          goto invalid_utf8;

        slice = g_strndup (data, n_bytes_read);
        result = JS_NewString (ctx, slice);
        g_free (slice);

        break;
      }
      case RESIN_MEMORY_VALUE_UTF16_STRING:
      {
        gchar * str_utf8;
        glong size;

        str_utf8 = g_utf16_to_utf8 (data, n_bytes_read, NULL, &size, NULL);
        if (str_utf8 == NULL)
          goto invalid_utf16;
        result = JS_NewString (ctx, str_utf8);
        g_free (str_utf8);

        break;
      }
      default:
        g_assert_not_reached ();
    }

  }
  else if (type == RESIN_MEMORY_VALUE_BYTE_ARRAY)
  {
    result = JS_NewArrayBufferCopy (ctx, NULL, 0);
  }
  else
  {
    goto invalid_length;
  }

  goto beach;

invalid_address:
  {
    _resin_quick_throw (ctx, "access violation reading 0x%" G_GINT64_MODIFIER "x",
        address);
    goto propagate_exception;
  }
invalid_length:
  {
    _resin_quick_throw_literal (ctx, "expected a length > 0");
    goto propagate_exception;
  }
invalid_utf8:
  {
    _resin_quick_throw (ctx, "can't decode byte 0x%02x in position %u",
        (guint8) *end, (guint) (end - (gchar *) data));
    goto propagate_exception;
  }
invalid_utf16:
  {
    _resin_quick_throw_literal (ctx, "invalid string");
    goto propagate_exception;
  }
propagate_exception:
  {
    result = JS_EXCEPTION;
    goto beach;
  }
beach:
  {
    g_free (data);

    return result;
  }
}

static JSValue
resin_quick_kernel_write (JSContext * ctx,
                        ResinMemoryValueType type,
                        ResinQuickArgs * args,
                        ResinQuickCore * core)
{
  ResinAddress address = 0;
  gssize s = 0;
  gsize u = 0;
  gint64 s64 = 0;
  guint64 u64 = 0;
  gdouble number = 0;
  gfloat number32 = 0;
  GBytes * bytes = NULL;
  const gchar * str = NULL;
  gunichar2 * str_utf16 = NULL;
  const guint8 * data = NULL;
  gsize str_length = 0;
  gsize length = 0;
  gboolean success;

  if (!resin_quick_kernel_check_api_available (ctx))
    return JS_EXCEPTION;

  switch (type)
  {
    case RESIN_MEMORY_VALUE_S8:
    case RESIN_MEMORY_VALUE_S16:
    case RESIN_MEMORY_VALUE_S32:
      if (!_resin_quick_args_parse (args, "Qz", &address, &s))
        return JS_EXCEPTION;
      break;
    case RESIN_MEMORY_VALUE_U8:
    case RESIN_MEMORY_VALUE_U16:
    case RESIN_MEMORY_VALUE_U32:
      if (!_resin_quick_args_parse (args, "QZ", &address, &u))
        return JS_EXCEPTION;
      break;
    case RESIN_MEMORY_VALUE_S64:
    case RESIN_MEMORY_VALUE_LONG:
      if (!_resin_quick_args_parse (args, "Qq", &address, &s64))
        return JS_EXCEPTION;
      break;
    case RESIN_MEMORY_VALUE_U64:
    case RESIN_MEMORY_VALUE_ULONG:
      if (!_resin_quick_args_parse (args, "QQ", &address, &u64))
        return JS_EXCEPTION;
      break;
    case RESIN_MEMORY_VALUE_FLOAT:
    case RESIN_MEMORY_VALUE_DOUBLE:
      if (!_resin_quick_args_parse (args, "Qn", &address, &number))
        return JS_EXCEPTION;
      number32 = (gfloat) number;
      break;
    case RESIN_MEMORY_VALUE_BYTE_ARRAY:
      if (!_resin_quick_args_parse (args, "QB", &address, &bytes))
        return JS_EXCEPTION;
      break;
    case RESIN_MEMORY_VALUE_UTF8_STRING:
    case RESIN_MEMORY_VALUE_UTF16_STRING:
      if (!_resin_quick_args_parse (args, "Qs", &address, &str))
        return JS_EXCEPTION;

      str_length = g_utf8_strlen (str, -1);
      if (type == RESIN_MEMORY_VALUE_UTF16_STRING)
        str_utf16 = g_utf8_to_utf16 (str, -1, NULL, NULL, NULL);

      break;
    default:
      g_assert_not_reached ();
  }

  switch (type)
  {
    case RESIN_MEMORY_VALUE_S8:
      data = (guint8 *) &s;
      length = 1;
      break;
    case RESIN_MEMORY_VALUE_U8:
      data = (guint8 *) &u;
      length = 1;
      break;
    case RESIN_MEMORY_VALUE_S16:
      data = (guint8 *) &s;
      length = 2;
      break;
    case RESIN_MEMORY_VALUE_U16:
      data = (guint8 *) &u;
      length = 2;
      break;
    case RESIN_MEMORY_VALUE_S32:
      data = (guint8 *) &s;
      length = 4;
      break;
    case RESIN_MEMORY_VALUE_U32:
      data = (guint8 *) &u;
      length = 4;
      break;
    case RESIN_MEMORY_VALUE_LONG:
    case RESIN_MEMORY_VALUE_S64:
      data = (guint8 *) &s64;
      length = 8;
      break;
    case RESIN_MEMORY_VALUE_ULONG:
    case RESIN_MEMORY_VALUE_U64:
      data = (guint8 *) &u64;
      length = 8;
      break;
    case RESIN_MEMORY_VALUE_FLOAT:
      data = (guint8 *) &number32;
      length = 4;
      break;
    case RESIN_MEMORY_VALUE_DOUBLE:
      data = (guint8 *) &number;
      length = 8;
      break;
    case RESIN_MEMORY_VALUE_BYTE_ARRAY:
      data = g_bytes_get_data (bytes, &length);
      break;
    case RESIN_MEMORY_VALUE_UTF8_STRING:
      data = (guint8 *) str;
      length = g_utf8_offset_to_pointer (str, str_length) - str + 1;
      break;
    case RESIN_MEMORY_VALUE_UTF16_STRING:
      data = (guint8 *) str_utf16;
      length = (str_length + 1) * sizeof (gunichar2);
      break;
    default:
      g_assert_not_reached ();
  }

  if (length <= 0)
    goto invalid_length;

  success = resin_kernel_write (address, data, length);

  g_free (str_utf16);

  if (!success)
    goto invalid_address;

  return JS_UNDEFINED;

invalid_address:
  {
    _resin_quick_throw (ctx, "access violation writing to 0x%" G_GINT64_MODIFIER
        "x", address);
    return JS_EXCEPTION;
  }
invalid_length:
  {
    _resin_quick_throw_literal (ctx, "expected a length > 0");
    return JS_EXCEPTION;
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_kernel_scan)
{
  ResinKernelScanContext sc;
  ResinAddress address;
  gsize size;

  if (!_resin_quick_args_parse (args, "QZMF{onMatch,onError,onComplete}",
      &address, &size, &sc.pattern, &sc.on_match, &sc.on_error,
      &sc.on_complete))
    return JS_EXCEPTION;

  sc.range.base_address = address;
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
      (ResinScriptJobFunc) resin_kernel_scan_context_run,
      g_slice_dup (ResinKernelScanContext, &sc),
      (GDestroyNotify) resin_kernel_scan_context_free);

  return JS_UNDEFINED;
}

static void
resin_kernel_scan_context_free (ResinKernelScanContext * self)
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

  g_slice_free (ResinKernelScanContext, self);
}

static void
resin_kernel_scan_context_run (ResinKernelScanContext * self)
{
  resin_kernel_scan (&self->range, self->pattern,
      (ResinMemoryScanMatchFunc) resin_kernel_scan_context_emit_match, self);

  if (self->result != RESIN_QUICK_MATCH_ERROR)
  {
    ResinQuickScope script_scope;

    _resin_quick_scope_enter (&script_scope, self->core);

    _resin_quick_scope_call_void (&script_scope, self->on_complete, JS_UNDEFINED,
        0, NULL);

    _resin_quick_scope_leave (&script_scope);
  }
}

static gboolean
resin_kernel_scan_context_emit_match (ResinAddress address,
                                    gsize size,
                                    ResinKernelScanContext * self)
{
  gboolean proceed;
  JSContext * ctx = self->ctx;
  ResinQuickCore * core = self->core;
  ResinQuickScope scope;
  JSValue argv[2];
  JSValue result;

  _resin_quick_scope_enter (&scope, core);

  argv[0] = _resin_quick_uint64_new (ctx, address, core);
  argv[1] = JS_NewUint32 (ctx, size);

  result = _resin_quick_scope_call (&scope, self->on_match, JS_UNDEFINED,
      G_N_ELEMENTS (argv), argv);

  JS_FreeValue (ctx, argv[0]);

  proceed = _resin_quick_process_match_result (ctx, &result, &self->result);

  _resin_quick_scope_leave (&scope);

  return proceed;
}

RESINJS_DEFINE_FUNCTION (resinjs_kernel_scan_sync)
{
  JSValue result;
  ResinAddress address;
  gsize size;
  ResinMatchPattern * pattern;
  ResinMemoryRange range;
  ResinMemoryScanSyncContext sc;

  if (!_resin_quick_args_parse (args, "QZM", &address, &size, &pattern))
    return JS_EXCEPTION;

  range.base_address = address;
  range.size = size;

  result = JS_NewArray (ctx);

  sc.matches = result;
  sc.index = 0;

  sc.ctx = ctx;
  sc.core = core;

  resin_kernel_scan (&range, pattern, (ResinMemoryScanMatchFunc) resin_append_match,
      &sc);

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
      _resin_quick_uint64_new (ctx, address, core),
      JS_PROP_C_W_E);
  JS_DefinePropertyValue (ctx, m, RESIN_QUICK_CORE_ATOM (core, size),
      JS_NewUint32 (ctx, size),
      JS_PROP_C_W_E);

  JS_DefinePropertyValueUint32 (ctx, sc->matches, sc->index, m, JS_PROP_C_W_E);
  sc->index++;

  return TRUE;
}

static void
resin_quick_enumerate_context_begin (ResinQuickEnumerateContext * ec,
                                   ResinQuickCore * core)
{
  ec->elements = JS_NewArray (core->ctx);
  ec->n = 0;

  ec->ctx = core->ctx;
  ec->core = core;
}

static JSValue
resin_quick_enumerate_context_end (ResinQuickEnumerateContext * ec)
{
  return ec->elements;
}

static gboolean
resin_quick_enumerate_context_collect (ResinQuickEnumerateContext * ec,
                                     JSValue element)
{
  JS_DefinePropertyValueUint32 (ec->ctx, ec->elements, ec->n++, element,
      JS_PROP_C_W_E);
  return TRUE;
}

static gboolean
resin_quick_kernel_check_api_available (JSContext * ctx)
{
  if (!resin_kernel_api_is_available ())
  {
    _resin_quick_throw_literal (ctx,
        "Kernel API is not available on this system");
    return FALSE;
  }

  return TRUE;
}
