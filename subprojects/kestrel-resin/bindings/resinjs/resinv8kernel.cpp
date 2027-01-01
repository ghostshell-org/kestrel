/*
 * Copyright (C) 2015-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2021 Abdelrahman Eid <hot3eed@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8kernel.h"

#include "resinv8enumeratecontext.h"
#include "resinv8macros.h"

#include <resin/resinkernel.h>
#include <string.h>

#define RESINJS_MODULE_NAME Kernel

using namespace v8;

enum ResinMemoryValueType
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

struct ResinKernelScanContext
{
  ResinMemoryRange range;
  ResinMatchPattern * pattern;
  Global<Function> * on_match;
  Global<Function> * on_error;
  Global<Function> * on_complete;

  ResinV8Core * core;
};

struct ResinKernelScanSyncContext
{
  Local<Array> matches;

  ResinV8Core * core;
};

RESINJS_DECLARE_GETTER (resinjs_kernel_get_available)
RESINJS_DECLARE_GETTER (resinjs_kernel_get_base)
RESINJS_DECLARE_SETTER (resinjs_kernel_set_base)
RESINJS_DECLARE_FUNCTION (resinjs_kernel_enumerate_modules)
static gboolean resin_emit_module (const ResinKernelModuleDetails * details,
    ResinV8EnumerateContext<ResinV8Kernel> * ec);
static Local<Object> resin_parse_module_details (
    const ResinKernelModuleDetails * details, ResinV8Core * core);
RESINJS_DECLARE_FUNCTION (resinjs_kernel_enumerate_ranges)
static gboolean resin_emit_range (const ResinRangeDetails * details,
    ResinV8EnumerateContext<ResinV8Kernel> * ec);
RESINJS_DECLARE_FUNCTION (resinjs_kernel_enumerate_module_ranges)
static gboolean resin_emit_module_range (
    const ResinKernelModuleRangeDetails * details,
    ResinV8EnumerateContext<ResinV8Kernel> * ec);
RESINJS_DECLARE_FUNCTION (resinjs_kernel_alloc)
RESINJS_DECLARE_FUNCTION (resinjs_kernel_protect)

static void resin_v8_kernel_read (ResinMemoryValueType type,
    const ResinV8Args * args, ReturnValue<Value> return_value);
static void resin_v8_kernel_write (ResinMemoryValueType type,
    const ResinV8Args * args);

#define RESIN_DEFINE_MEMORY_READ(T) \
    RESINJS_DEFINE_FUNCTION (resinjs_kernel_read_##T) \
    { \
      resin_v8_kernel_read (RESIN_MEMORY_VALUE_##T, args, info.GetReturnValue ()); \
    }
#define RESIN_DEFINE_MEMORY_WRITE(T) \
    RESINJS_DEFINE_FUNCTION (resinjs_kernel_write_##T) \
    { \
      resin_v8_kernel_write (RESIN_MEMORY_VALUE_##T, args); \
    }
#define RESIN_DEFINE_MEMORY_READ_WRITE(T) \
    RESIN_DEFINE_MEMORY_READ (T); \
    RESIN_DEFINE_MEMORY_WRITE (T)

#define RESINJS_EXPORT_MEMORY_READ(N, T) \
    { "read" N, resinjs_kernel_read_##T }
#define RESINJS_EXPORT_MEMORY_WRITE(N, T) \
    { "write" N, resinjs_kernel_write_##T }
#define RESINJS_EXPORT_MEMORY_READ_WRITE(N, T) \
    RESINJS_EXPORT_MEMORY_READ (N, T), \
    RESINJS_EXPORT_MEMORY_WRITE (N, T)

RESIN_DEFINE_MEMORY_READ_WRITE (S8)
RESIN_DEFINE_MEMORY_READ_WRITE (U8)
RESIN_DEFINE_MEMORY_READ_WRITE (S16)
RESIN_DEFINE_MEMORY_READ_WRITE (U16)
RESIN_DEFINE_MEMORY_READ_WRITE (S32)
RESIN_DEFINE_MEMORY_READ_WRITE (U32)
RESIN_DEFINE_MEMORY_READ_WRITE (S64)
RESIN_DEFINE_MEMORY_READ_WRITE (U64)
RESIN_DEFINE_MEMORY_READ_WRITE (LONG)
RESIN_DEFINE_MEMORY_READ_WRITE (ULONG)
RESIN_DEFINE_MEMORY_READ_WRITE (FLOAT)
RESIN_DEFINE_MEMORY_READ_WRITE (DOUBLE)
RESIN_DEFINE_MEMORY_READ_WRITE (BYTE_ARRAY)
RESIN_DEFINE_MEMORY_READ (C_STRING)
RESIN_DEFINE_MEMORY_READ_WRITE (UTF8_STRING)
RESIN_DEFINE_MEMORY_READ_WRITE (UTF16_STRING)

RESINJS_DECLARE_FUNCTION (resinjs_kernel_scan)
static void resin_kernel_scan_context_free (ResinKernelScanContext * self);
static void resin_kernel_scan_context_run (ResinKernelScanContext * self);
static gboolean resin_kernel_scan_context_emit_match (ResinAddress address,
    gsize size, ResinKernelScanContext * self);
RESINJS_DECLARE_FUNCTION (resinjs_kernel_scan_sync)
static gboolean resin_append_match (ResinAddress address, gsize size,
    ResinKernelScanSyncContext * ctx);

static gboolean resin_v8_kernel_check_api_available (Isolate * isolate);

static const ResinV8Property resinjs_kernel_values[] =
{
  { "available", resinjs_kernel_get_available, NULL },
  { "base", resinjs_kernel_get_base, resinjs_kernel_set_base },

  { NULL, NULL, NULL }
};

static const ResinV8Function resinjs_kernel_functions[] =
{
  { "enumerateModules", resinjs_kernel_enumerate_modules },
  { "_enumerateRanges", resinjs_kernel_enumerate_ranges },
  { "enumerateModuleRanges", resinjs_kernel_enumerate_module_ranges },
  { "alloc", resinjs_kernel_alloc },
  { "protect", resinjs_kernel_protect },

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

  { "_scan", resinjs_kernel_scan },
  { "scanSync", resinjs_kernel_scan_sync },

  { NULL, NULL }
};

void
_resin_v8_kernel_init (ResinV8Kernel * self,
                     ResinV8Core * core,
                     Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto kernel = _resin_v8_create_module ("Kernel", scope, isolate);
  kernel->Set (_resin_v8_string_new_ascii (isolate, "pageSize"),
      Number::New (isolate, resin_kernel_query_page_size ()), ReadOnly);
  _resin_v8_module_add (module, kernel, resinjs_kernel_values, isolate);
  _resin_v8_module_add (module, kernel, resinjs_kernel_functions, isolate);
}

void
_resin_v8_kernel_realize (ResinV8Kernel * self)
{
}

void
_resin_v8_kernel_dispose (ResinV8Kernel * self)
{
}

void
_resin_v8_kernel_finalize (ResinV8Kernel * self)
{
}

RESINJS_DEFINE_GETTER (resinjs_kernel_get_available)
{
  info.GetReturnValue ().Set (!!resin_kernel_api_is_available ());
}

RESINJS_DEFINE_GETTER (resinjs_kernel_get_base)
{
  if (!resin_v8_kernel_check_api_available (isolate))
    return;

  ResinAddress address = resin_kernel_find_base_address ();
  info.GetReturnValue ().Set (_resin_v8_uint64_new (address, core));
}

RESINJS_DEFINE_SETTER (resinjs_kernel_set_base)
{
  if (!resin_v8_kernel_check_api_available (isolate))
    return;

  ResinAddress address;
  if (!_resin_v8_uint64_get (value, &address, core))
    return;

  resin_kernel_set_base_address (address);
}

RESINJS_DEFINE_FUNCTION (resinjs_kernel_enumerate_modules)
{
  if (!resin_v8_kernel_check_api_available (isolate))
    return;

  ResinV8EnumerateContext<ResinV8Kernel> ec (isolate, module);

  resin_kernel_enumerate_modules ((ResinFoundKernelModuleFunc) resin_emit_module,
      &ec);

  info.GetReturnValue ().Set (ec.End ());
}

static gboolean
resin_emit_module (const ResinKernelModuleDetails * details,
                 ResinV8EnumerateContext<ResinV8Kernel> * ec)
{
  return ec->Collect (resin_parse_module_details (details, ec->parent->core));
}

static Local<Object>
resin_parse_module_details (const ResinKernelModuleDetails * details,
                          ResinV8Core * core)
{
  auto module = Object::New (core->isolate);
  _resin_v8_object_set_utf8 (module, "name", details->name, core);
  _resin_v8_object_set_uint64 (module, "base", details->range->base_address,
      core);
  _resin_v8_object_set_uint (module, "size", details->range->size, core);
  return module;
}

RESINJS_DEFINE_FUNCTION (resinjs_kernel_enumerate_ranges)
{
  if (!resin_v8_kernel_check_api_available (isolate))
    return;

  ResinPageProtection prot;
  if (!_resin_v8_args_parse (args, "m", &prot))
    return;

  ResinV8EnumerateContext<ResinV8Kernel> ec (isolate, module);

  resin_kernel_enumerate_ranges (prot, (ResinFoundRangeFunc) resin_emit_range, &ec);

  info.GetReturnValue ().Set (ec.End ());
}

static gboolean
resin_emit_range (const ResinRangeDetails * details,
                ResinV8EnumerateContext<ResinV8Kernel> * ec)
{
  auto core = ec->parent->core;

  auto range = Object::New (ec->isolate);
  _resin_v8_object_set_uint64 (range, "base", details->range->base_address,
      core);
  _resin_v8_object_set_uint (range, "size", details->range->size, core);
  _resin_v8_object_set_page_protection (range, "protection", details->protection,
      core);

  return ec->Collect (range);
}

RESINJS_DEFINE_FUNCTION (resinjs_kernel_enumerate_module_ranges)
{
  if (!resin_v8_kernel_check_api_available (isolate))
    return;

  gchar * module_name;
  ResinPageProtection prot;
  if (!_resin_v8_args_parse (args, "s?m", &module_name, &prot))
    return;

  ResinV8EnumerateContext<ResinV8Kernel> ec (isolate, module);

  resin_kernel_enumerate_module_ranges (
    (module_name == NULL) ? "Kernel" : module_name, prot,
    (ResinFoundKernelModuleRangeFunc) resin_emit_module_range, &ec);

  info.GetReturnValue ().Set (ec.End ());

  g_free (module_name);
}

static gboolean
resin_emit_module_range (const ResinKernelModuleRangeDetails * details,
                       ResinV8EnumerateContext<ResinV8Kernel> * ec)
{
  auto core = ec->parent->core;

  auto range = Object::New (ec->isolate);
  _resin_v8_object_set_utf8 (range, "name", details->name, core);
  _resin_v8_object_set_uint64 (range, "base", details->address, core);
  _resin_v8_object_set_uint (range, "size", details->size, core);
  _resin_v8_object_set_page_protection (range, "protection", details->protection,
      core);

  return ec->Collect (range);
}

RESINJS_DEFINE_FUNCTION (resinjs_kernel_alloc)
{
  if (!resin_v8_kernel_check_api_available (isolate))
    return;

  gsize size;
  if (!_resin_v8_args_parse (args, "Z", &size))
    return;

  if (size == 0 || size > 0x7fffffff)
  {
    _resin_v8_throw_ascii_literal (isolate, "invalid size");
    return;
  }

  gsize page_size = resin_kernel_query_page_size ();
  guint n_pages = ((size + page_size - 1) & ~(page_size - 1)) / page_size;

  ResinAddress address = resin_kernel_alloc_n_pages (n_pages);

  ResinV8KernelResource * res = _resin_v8_kernel_resource_new (address,
      n_pages * page_size, resin_kernel_free_pages, core);

  info.GetReturnValue ().Set (Local<Object>::New (isolate, *res->instance));
}

RESINJS_DEFINE_FUNCTION (resinjs_kernel_protect)
{
  if (!resin_v8_kernel_check_api_available (isolate))
    return;

  ResinAddress address;
  gsize size;
  ResinPageProtection prot;
  if (!_resin_v8_args_parse (args, "QZm", &address, &size, &prot))
    return;

  if (size > 0x7fffffff)
  {
    _resin_v8_throw_ascii_literal (isolate, "invalid size");
    return;
  }

  bool success;
  if (size != 0)
    success = !!resin_kernel_try_mprotect (address, size, prot);
  else
    success = true;

  info.GetReturnValue ().Set (success);
}

static void
resin_v8_kernel_read (ResinMemoryValueType type,
                    const ResinV8Args * args,
                    ReturnValue<Value> return_value)
{
  auto core = args->core;
  auto isolate = core->isolate;
  if (!resin_v8_kernel_check_api_available (isolate))
    return;

  ResinAddress address;
  gssize length = 0;

  switch (type)
  {
    case RESIN_MEMORY_VALUE_BYTE_ARRAY:
    case RESIN_MEMORY_VALUE_C_STRING:
    case RESIN_MEMORY_VALUE_UTF8_STRING:
    case RESIN_MEMORY_VALUE_UTF16_STRING:
      if (!_resin_v8_args_parse (args, "QZ", &address, &length))
        return;
      break;
    default:
      if (!_resin_v8_args_parse (args, "Q", &address))
        return;
      break;
  }

  if (address == 0)
  {
    return_value.Set (Null (isolate));
    return;
  }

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
        g_assert_not_reached ();
    }
  }

  Local<Value> result;
  if (length > 0)
  {
    gsize n_bytes_read;
    auto data = resin_kernel_read (address, length, &n_bytes_read);
    if (data == NULL)
    {
      _resin_v8_throw_ascii (isolate,
          "access violation reading 0x%" G_GINT64_MODIFIER "x",
          address);
      return;
    }

    switch (type)
    {
      case RESIN_MEMORY_VALUE_S8:
        result = Integer::New (isolate, *((gint8 *) data));
        break;
      case RESIN_MEMORY_VALUE_U8:
        result = Integer::NewFromUnsigned (isolate, *((guint8 *) data));
        break;
      case RESIN_MEMORY_VALUE_S16:
        result = Integer::New (isolate, *((gint16 *) data));
        break;
      case RESIN_MEMORY_VALUE_U16:
        result = Integer::NewFromUnsigned (isolate, *((guint16 *) data));
        break;
      case RESIN_MEMORY_VALUE_S32:
        result = Integer::New (isolate, *((gint32 *) data));
        break;
      case RESIN_MEMORY_VALUE_U32:
        result = Integer::NewFromUnsigned (isolate, *((guint32 *) data));
        break;
      case RESIN_MEMORY_VALUE_S64:
        result = _resin_v8_int64_new (*((gint64 *) data), core);
        break;
      case RESIN_MEMORY_VALUE_U64:
        result = _resin_v8_uint64_new (*((guint64 *) data), core);
        break;
      case RESIN_MEMORY_VALUE_LONG:
        result = _resin_v8_int64_new (*((glong *) data), core);
        break;
      case RESIN_MEMORY_VALUE_ULONG:
        result = _resin_v8_uint64_new (*((gulong *) data), core);
        break;
      case RESIN_MEMORY_VALUE_FLOAT:
        result = Number::New (isolate, *((gfloat *) data));
        break;
      case RESIN_MEMORY_VALUE_DOUBLE:
        result = Number::New (isolate, *((gdouble *) data));
        break;
      case RESIN_MEMORY_VALUE_BYTE_ARRAY:
        result = _resin_v8_array_buffer_new_take (isolate,
            g_steal_pointer (&data), n_bytes_read);
        break;
      case RESIN_MEMORY_VALUE_C_STRING:
      {
        gchar * str = g_utf8_make_valid ((gchar *) data, length);
        result = String::NewFromUtf8 (isolate, str).ToLocalChecked ();
        g_free (str);

        break;
      }
      case RESIN_MEMORY_VALUE_UTF8_STRING:
      {
        const gchar * end;
        if (!g_utf8_validate ((gchar *) data, length, &end))
        {
          _resin_v8_throw_ascii (isolate,
              "can't decode byte 0x%02x in position %u",
              (guint8) *end, (guint) (end - (gchar *) data));
          break;
        }

        result = String::NewFromUtf8 (isolate, (gchar *) data,
            NewStringType::kNormal, length).ToLocalChecked ();

        break;
      }
      case RESIN_MEMORY_VALUE_UTF16_STRING:
      {
        auto str_utf16 = (gunichar2 *) data;

        glong size;
        auto str_utf8 = g_utf16_to_utf8 (str_utf16, length, NULL, &size, NULL);
        if (str_utf8 == NULL)
        {
          _resin_v8_throw_ascii_literal (isolate, "invalid string");
          break;
        }

        if (size != 0)
        {
          result = String::NewFromUtf8 (isolate, str_utf8,
              NewStringType::kNormal, size).ToLocalChecked ();
        }
        else
        {
          result = String::Empty (isolate);
        }

        g_free (str_utf8);

        break;
      }
    }

    g_free (data);
  }
  else
  {
    switch (type)
    {
      case RESIN_MEMORY_VALUE_C_STRING:
      case RESIN_MEMORY_VALUE_UTF8_STRING:
      case RESIN_MEMORY_VALUE_UTF16_STRING:
        result = String::Empty (isolate);
        break;
      case RESIN_MEMORY_VALUE_BYTE_ARRAY:
        result = ArrayBuffer::New (isolate, 0);
        break;
      default:
        _resin_v8_throw_ascii (isolate, "please provide a length > 0");
        return;
    }
  }

  if (!result.IsEmpty ())
    return_value.Set (result);
}

static void
resin_v8_kernel_write (ResinMemoryValueType type,
                     const ResinV8Args * args)
{
  auto core = args->core;
  auto isolate = core->isolate;
  gssize s = 0;
  gsize u = 0;
  gint64 s64 = 0;
  guint64 u64 = 0;
  gdouble number = 0;
  gfloat number32 = 0;
  GBytes * bytes = NULL;
  gchar * str = NULL;
  gsize str_length = 0;
  gunichar2 * str_utf16 = NULL;

  if (!resin_v8_kernel_check_api_available (isolate))
    return;

  ResinAddress address = 0;
  guint8 * data = NULL;

  switch (type)
  {
    case RESIN_MEMORY_VALUE_S8:
    case RESIN_MEMORY_VALUE_S16:
    case RESIN_MEMORY_VALUE_S32:
      if (!_resin_v8_args_parse (args, "Qz", &address, &s))
        return;
      break;
    case RESIN_MEMORY_VALUE_U8:
    case RESIN_MEMORY_VALUE_U16:
    case RESIN_MEMORY_VALUE_U32:
      if (!_resin_v8_args_parse (args, "QZ", &address, &u))
        return;
      break;
    case RESIN_MEMORY_VALUE_S64:
    case RESIN_MEMORY_VALUE_LONG:
      if (!_resin_v8_args_parse (args, "Qq", &address, &s64))
        return;
      break;
    case RESIN_MEMORY_VALUE_U64:
    case RESIN_MEMORY_VALUE_ULONG:
      if (!_resin_v8_args_parse (args, "QQ", &address, &u64))
        return;
      break;
    case RESIN_MEMORY_VALUE_FLOAT:
    case RESIN_MEMORY_VALUE_DOUBLE:
      if (!_resin_v8_args_parse (args, "Qn", &address, &number))
        return;
      number32 = (gfloat) number;
      break;
    case RESIN_MEMORY_VALUE_BYTE_ARRAY:
      if (!_resin_v8_args_parse (args, "QB", &address, &bytes))
        return;
      break;
    case RESIN_MEMORY_VALUE_UTF8_STRING:
    case RESIN_MEMORY_VALUE_UTF16_STRING:
      if (!_resin_v8_args_parse (args, "Qs", &address, &str))
        return;

      str_length = g_utf8_strlen (str, -1);

      if (type == RESIN_MEMORY_VALUE_UTF16_STRING)
        str_utf16 = g_utf8_to_utf16 (str, -1, NULL, NULL, NULL);

      break;
    default:
      g_assert_not_reached ();
  }

  gsize length = 0;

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
    {
      data = (guint8 *) g_bytes_get_data (bytes, &length);
      break;
    }
    case RESIN_MEMORY_VALUE_UTF8_STRING:
    {
      data = (guint8 *) str;
      length = g_utf8_offset_to_pointer (str, str_length) - str + 1;
      break;
    }
    case RESIN_MEMORY_VALUE_UTF16_STRING:
    {
      data = (guint8 *) str_utf16;
      length = (str_length + 1) * sizeof (gunichar2);
      break;
    }
    default:
      g_assert_not_reached ();
  }

  if (length > 0)
  {
    if (!resin_kernel_write (address, data, length))
    {
      _resin_v8_throw_ascii (isolate,
          "access violation writing to 0x%" G_GINT64_MODIFIER "x",
          address);
    }
  }
  else
  {
    _resin_v8_throw_ascii (isolate, "please provide a length > 0");
  }

  g_bytes_unref (bytes);
  g_free (str);
  g_free (str_utf16);
}

RESINJS_DEFINE_FUNCTION (resinjs_kernel_scan)
{
  ResinAddress address;
  gsize size;
  ResinMatchPattern * pattern;
  Local<Function> on_match, on_error, on_complete;
  if (!_resin_v8_args_parse (args, "QZMF{onMatch,onError,onComplete}", &address,
      &size, &pattern, &on_match, &on_error, &on_complete))
    return;

  ResinMemoryRange range;
  range.base_address = address;
  range.size = size;

  auto ctx = g_slice_new0 (ResinKernelScanContext);
  ctx->range = range;
  ctx->pattern = pattern;
  ctx->on_match = new Global<Function> (isolate, on_match);
  ctx->on_error = new Global<Function> (isolate, on_error);
  ctx->on_complete = new Global<Function> (isolate, on_complete);
  ctx->core = core;

  _resin_v8_core_pin (core);
  _resin_v8_core_push_job (core, (ResinScriptJobFunc) resin_kernel_scan_context_run,
      ctx, (GDestroyNotify) resin_kernel_scan_context_free);
}

static void
resin_kernel_scan_context_free (ResinKernelScanContext * self)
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

  g_slice_free (ResinKernelScanContext, self);
}

static void
resin_kernel_scan_context_run (ResinKernelScanContext * self)
{
  auto core = self->core;
  auto isolate = core->isolate;
  auto context = isolate->GetCurrentContext ();

  resin_kernel_scan (&self->range, self->pattern,
      (ResinMemoryScanMatchFunc) resin_kernel_scan_context_emit_match, self);

  ScriptScope script_scope (core->script);

  auto on_complete (Local<Function>::New (isolate, *self->on_complete));
  auto recv = Undefined (isolate);
  auto result = on_complete->Call (context, recv, 0, nullptr);
  _resin_v8_ignore_result (result);
}

static gboolean
resin_kernel_scan_context_emit_match (ResinAddress address,
                                    gsize size,
                                    ResinKernelScanContext * self)
{
  ScriptScope scope (self->core->script);
  auto isolate = self->core->isolate;
  auto context = isolate->GetCurrentContext ();

  gboolean proceed = TRUE;

  auto on_match = Local<Function>::New (isolate, *self->on_match);
  auto recv = Undefined (isolate);
  Local<Value> argv[] = {
    _resin_v8_uint64_new (address, self->core),
    Integer::NewFromUnsigned (isolate, size)
  };
  Local<Value> result;
  if (on_match->Call (context, recv, G_N_ELEMENTS (argv), argv)
      .ToLocal (&result) && result->IsString ())
  {
    v8::String::Utf8Value str (isolate, result);
    proceed = strcmp (*str, "stop") != 0;
  }

  return proceed;
}

RESINJS_DEFINE_FUNCTION (resinjs_kernel_scan_sync)
{
  ResinAddress address;
  gsize size;
  ResinMatchPattern * pattern;
  if (!_resin_v8_args_parse (args, "QZM", &address, &size, &pattern))
    return;

  ResinMemoryRange range;
  range.base_address = address;
  range.size = size;

  ResinKernelScanSyncContext ctx;
  ctx.matches = Array::New (isolate);
  ctx.core = core;

  resin_kernel_scan (&range, pattern, (ResinMemoryScanMatchFunc) resin_append_match,
      &ctx);

  info.GetReturnValue ().Set (ctx.matches);

  resin_match_pattern_unref (pattern);
}

static gboolean
resin_append_match (ResinAddress address,
                  gsize size,
                  ResinKernelScanSyncContext * ctx)
{
  ResinV8Core * core = ctx->core;

  auto match = Object::New (core->isolate);
  _resin_v8_object_set_uint64 (match, "address", address, core);
  _resin_v8_object_set_uint (match, "size", size, core);
  ctx->matches->Set (core->isolate->GetCurrentContext (),
      ctx->matches->Length (), match).ToChecked ();

  return TRUE;
}

static gboolean
resin_v8_kernel_check_api_available (Isolate * isolate)
{
  if (!resin_kernel_api_is_available ())
  {
    _resin_v8_throw_ascii_literal (isolate,
        "Kernel API is not available on this system");
    return FALSE;
  }

  return TRUE;
}
