/*
 * Copyright (C) 2018-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C)      2021 Abdelrahman Eid <hot3eed@gmail.com>
 * Copyright (C)      2025 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resindarwinsymbolicator-priv.h"

#include "resin-init.h"
#include "resinapiresolver.h"
#include "resinleb.h"
#include "resinmachomodule.h"
#include "resinmodule-darwin.h"
#include "resinmodulemap.h"
#include "resinobjcapiresolver-priv.h"

#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <glib/gprintf.h>

#define kCSNull ((CSTypeRef) { NULL, NULL })
#define kCSNow  G_GUINT64_CONSTANT (0x8000000000000000)

typedef struct _CSTypeRef CSTypeRef;
typedef struct _CSRange CSRange;
typedef uint64_t CSTime;

typedef CSTypeRef CSSymbolicatorRef;
typedef CSTypeRef CSSymbolRef;
typedef CSTypeRef CSSymbolOwnerRef;
typedef CSTypeRef CSSourceInfoRef;

typedef int (^ CSEachSymbolBlock) (CSSymbolRef symbol);
typedef int (^ CSEachSymbolOwnerBlock) (CSSymbolOwnerRef owner);

typedef struct _ResinCollectFunctionsOperation ResinCollectFunctionsOperation;
typedef struct _ResinFunction ResinFunction;
typedef struct _ResinSectionFromAddressOperation ResinSectionFromAddressOperation;

struct _CSTypeRef
{
  void * data;
  void * obj;
};

struct _ResinDarwinSymbolicator
{
  GObject object;

  gchar * path;
  ResinCpuType cpu_type;

  mach_port_t task;

  CSSymbolicatorRef handle;

  GRWLock rwlock;
  ResinApiResolver * objc_resolver;
  ResinModuleMap * modules;
  GHashTable * functions;
};

enum
{
  PROP_0,
  PROP_PATH,
  PROP_CPU_TYPE,
  PROP_TASK,
};

struct _CSRange
{
  uint64_t location;
  uint64_t length;
};

struct _ResinCollectFunctionsOperation
{
  ResinMachoModule * module;
  gconstpointer linkedit;
  GArray * functions;
};

struct _ResinFunction
{
  ResinAddress address;
  guint64 size;
};

struct _ResinSectionFromAddressOperation
{
  ResinAddress address;
  ResinMachoSectionDetails sect_details;
};

static void resin_darwin_symbolicator_dispose (GObject * object);
static void resin_darwin_symbolicator_finalize (GObject * object);
static void resin_darwin_symbolicator_get_property (GObject * object,
    guint property_id, GValue * value, GParamSpec * pspec);
static void resin_darwin_symbolicator_set_property (GObject * object,
    guint property_id, const GValue * value, GParamSpec * pspec);
static void resin_darwin_symbolicator_foreach_symbol_with_name (
    ResinDarwinSymbolicator * self, const gchar * name, CSEachSymbolBlock block);
static gboolean resin_is_c_identifier (const gchar * name);
static gboolean resin_darwin_symbolicator_synthesize_details_from_address (
    ResinDarwinSymbolicator * self, ResinAddress address,
    ResinDebugSymbolDetails * details);
static GArray * resin_darwin_symbolicator_get_functions_for_module (
    ResinDarwinSymbolicator * self, ResinMachoModule * module,
    gboolean write_locked);
static gboolean resin_collect_functions (
    const ResinMachoFunctionStartsDetails * details, gpointer user_data);
static gint resin_compare_functions (const ResinFunction * key,
    const ResinFunction * b);
static gboolean resin_get_section_from_address (
    const ResinMachoSectionDetails * details, gpointer user_data);

static cpu_type_t resin_cpu_type_to_darwin (ResinCpuType cpu_type);
static ResinAddress resin_cs_symbol_address (CSSymbolRef symbol);

static gboolean resin_cs_ensure_library_loaded (void);
static gpointer resin_cs_load_library (gpointer data);
static void resin_cs_unload_library (void);

G_DEFINE_TYPE (ResinDarwinSymbolicator, resin_darwin_symbolicator, G_TYPE_OBJECT)

static void * resin_cs;

#define RESIN_DECLARE_CS_FUNC(N, R, A) \
    typedef R (* G_PASTE (G_PASTE (CS, N), Func)) A; \
    static G_PASTE (G_PASTE (CS, N), Func) G_PASTE (CS, N)

RESIN_DECLARE_CS_FUNC (IsNull, Boolean, (CSTypeRef cs));
RESIN_DECLARE_CS_FUNC (Release, void, (CSTypeRef cs));

RESIN_DECLARE_CS_FUNC (SymbolicatorCreateWithPathAndArchitecture,
    CSSymbolicatorRef, (const char * path, cpu_type_t cpu_type));
RESIN_DECLARE_CS_FUNC (SymbolicatorCreateWithTask, CSSymbolicatorRef,
    (task_t task));
RESIN_DECLARE_CS_FUNC (SymbolicatorGetSymbolWithAddressAtTime, CSSymbolRef,
    (CSSymbolicatorRef symbolicator, mach_vm_address_t address, CSTime time));
RESIN_DECLARE_CS_FUNC (SymbolicatorGetSourceInfoWithAddressAtTime,
    CSSourceInfoRef, (CSSymbolicatorRef symbolicator, mach_vm_address_t address,
    CSTime time));
RESIN_DECLARE_CS_FUNC (SymbolicatorForeachSymbolAtTime, int,
    (CSSymbolicatorRef symbolicator, CSTime time, CSEachSymbolBlock block));
RESIN_DECLARE_CS_FUNC (SymbolicatorForeachSymbolWithNameAtTime, int,
    (CSSymbolicatorRef symbolicator, const char * name, CSTime time,
    CSEachSymbolBlock block));
RESIN_DECLARE_CS_FUNC (SymbolicatorForeachSymbolWithMangledNameAtTime, int,
    (CSSymbolicatorRef symbolicator, const char * name, CSTime time,
    CSEachSymbolBlock block));
RESIN_DECLARE_CS_FUNC (SymbolicatorForeachSymbolOwnerWithPathAtTime, int,
    (CSSymbolicatorRef symbolicator, const char * path, CSTime time,
    CSEachSymbolOwnerBlock block));
RESIN_DECLARE_CS_FUNC (SymbolicatorAddSymbolOwner, void,
    (CSSymbolicatorRef symbolicator, CSSymbolOwnerRef owner));

RESIN_DECLARE_CS_FUNC (SymbolGetName, const char *, (CSSymbolRef symbol));
RESIN_DECLARE_CS_FUNC (SymbolGetRange, CSRange, (CSSymbolRef symbol));
RESIN_DECLARE_CS_FUNC (SymbolGetSymbolOwner, CSSymbolOwnerRef,
    (CSSymbolRef symbol));
RESIN_DECLARE_CS_FUNC (SymbolIsFunction, Boolean, (CSSymbolRef symbol));
RESIN_DECLARE_CS_FUNC (SymbolIsThumb, Boolean, (CSSymbolRef symbol));

RESIN_DECLARE_CS_FUNC (SymbolOwnerGetName, const char *,
    (CSSymbolOwnerRef owner));
RESIN_DECLARE_CS_FUNC (SymbolOwnerGetBaseAddress, unsigned long long,
    (CSSymbolOwnerRef owner));

RESIN_DECLARE_CS_FUNC (SourceInfoGetPath, const char *,
    (CSSourceInfoRef info));
RESIN_DECLARE_CS_FUNC (SourceInfoGetLineNumber, int,
    (CSSourceInfoRef info));
RESIN_DECLARE_CS_FUNC (SourceInfoGetColumn, int,
    (CSSourceInfoRef info));

#undef RESIN_DECLARE_CS_FUNC

static void
resin_darwin_symbolicator_class_init (ResinDarwinSymbolicatorClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = resin_darwin_symbolicator_dispose;
  object_class->finalize = resin_darwin_symbolicator_finalize;
  object_class->get_property = resin_darwin_symbolicator_get_property;
  object_class->set_property = resin_darwin_symbolicator_set_property;

  g_object_class_install_property (object_class, PROP_PATH,
      g_param_spec_string ("path", "Path", "Path", NULL,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_CPU_TYPE,
      g_param_spec_uint ("cpu-type", "CpuType", "CPU type", 0, G_MAXUINT,
      RESIN_CPU_INVALID, G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY |
      G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_TASK,
      g_param_spec_uint ("task", "Task", "Mach task", 0, G_MAXUINT,
      MACH_PORT_NULL, G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY |
      G_PARAM_STATIC_STRINGS));
}

static void
resin_darwin_symbolicator_init (ResinDarwinSymbolicator * self)
{
  self->functions = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) g_array_unref);
  g_rw_lock_init (&self->rwlock);
}

static void
resin_darwin_symbolicator_dispose (GObject * object)
{
  ResinDarwinSymbolicator * self = RESIN_DARWIN_SYMBOLICATOR (object);

  if (resin_cs_ensure_library_loaded () && !CSIsNull (self->handle))
  {
    CSRelease (self->handle);
    self->handle = kCSNull;
  }

  g_clear_pointer (&self->functions, g_hash_table_unref);
  g_clear_object (&self->modules);
  g_clear_object (&self->objc_resolver);
  g_rw_lock_clear (&self->rwlock);

  G_OBJECT_CLASS (resin_darwin_symbolicator_parent_class)->dispose (object);
}

static void
resin_darwin_symbolicator_finalize (GObject * object)
{
  ResinDarwinSymbolicator * self = RESIN_DARWIN_SYMBOLICATOR (object);

  g_free (self->path);

  G_OBJECT_CLASS (resin_darwin_symbolicator_parent_class)->finalize (object);
}

static void
resin_darwin_symbolicator_get_property (GObject * object,
                                      guint property_id,
                                      GValue * value,
                                      GParamSpec * pspec)
{
  ResinDarwinSymbolicator * self = RESIN_DARWIN_SYMBOLICATOR (object);

  switch (property_id)
  {
    case PROP_PATH:
      g_value_set_string (value, self->path);
      break;
    case PROP_CPU_TYPE:
      g_value_set_uint (value, self->cpu_type);
      break;
    case PROP_TASK:
      g_value_set_uint (value, self->task);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

static void
resin_darwin_symbolicator_set_property (GObject * object,
                                      guint property_id,
                                      const GValue * value,
                                      GParamSpec * pspec)
{
  ResinDarwinSymbolicator * self = RESIN_DARWIN_SYMBOLICATOR (object);

  switch (property_id)
  {
    case PROP_PATH:
      g_free (self->path);
      self->path = g_value_dup_string (value);
      break;
    case PROP_CPU_TYPE:
      self->cpu_type = g_value_get_uint (value);
      break;
    case PROP_TASK:
      self->task = g_value_get_uint (value);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

ResinDarwinSymbolicator *
resin_darwin_symbolicator_new_with_path (const gchar * path,
                                       ResinCpuType cpu_type,
                                       GError ** error)
{
  ResinDarwinSymbolicator * symbolicator;

  symbolicator = g_object_new (RESIN_DARWIN_TYPE_SYMBOLICATOR,
      "path", path,
      NULL);
  if (!resin_darwin_symbolicator_load (symbolicator, error))
  {
    g_object_unref (symbolicator);
    symbolicator = NULL;
  }

  return symbolicator;
}

ResinDarwinSymbolicator *
resin_darwin_symbolicator_new_with_task (mach_port_t task,
                                       GError ** error)
{
  ResinDarwinSymbolicator * symbolicator;

  symbolicator = g_object_new (RESIN_DARWIN_TYPE_SYMBOLICATOR,
      "task", task,
      NULL);
  if (!resin_darwin_symbolicator_load (symbolicator, error))
  {
    g_object_unref (symbolicator);
    symbolicator = NULL;
  }

  return symbolicator;
}

gboolean
resin_darwin_symbolicator_load (ResinDarwinSymbolicator * self,
                              GError ** error)
{
  if (!resin_cs_ensure_library_loaded ())
    goto not_available;

  if (!CSIsNull (self->handle))
    return TRUE;

  if (self->path != NULL)
  {
    self->handle = CSSymbolicatorCreateWithPathAndArchitecture (self->path,
        resin_cpu_type_to_darwin (self->cpu_type));
    if (CSIsNull (self->handle))
      goto invalid_path;
  }
  else
  {
    self->handle = CSSymbolicatorCreateWithTask (self->task);
    if (CSIsNull (self->handle))
      goto invalid_task;
  }

  return TRUE;

not_available:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
        "CoreSymbolication not available");
    return FALSE;
  }
invalid_path:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT,
        "File not found");
    return FALSE;
  }
invalid_task:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT,
        "Target process is gone");
    return FALSE;
  }
}

gboolean
resin_darwin_symbolicator_details_from_address (ResinDarwinSymbolicator * self,
                                              ResinAddress address,
                                              ResinDebugSymbolDetails * details)
{
  CSSymbolRef symbol;
  CSSymbolOwnerRef owner;
  const char * name;
  unsigned long long owner_base;
  CSSourceInfoRef info;

  g_rw_lock_reader_lock (&self->rwlock);

  symbol = CSSymbolicatorGetSymbolWithAddressAtTime (self->handle, address,
      kCSNow);
  if (CSIsNull (symbol))
  {
    g_rw_lock_reader_unlock (&self->rwlock);

    return resin_darwin_symbolicator_synthesize_details_from_address (self,
        address, details);
  }

  owner = CSSymbolGetSymbolOwner (symbol);
  owner_base = CSSymbolOwnerGetBaseAddress (owner);

  details->address = address;
  g_strlcpy (details->module_name, CSSymbolOwnerGetName (owner),
      sizeof (details->module_name));
  name = CSSymbolGetName (symbol);
  if (name != NULL)
    g_strlcpy (details->symbol_name, name, sizeof (details->symbol_name));

  info = CSSymbolicatorGetSourceInfoWithAddressAtTime (self->handle,
      GPOINTER_TO_SIZE (address), kCSNow);
  if (!CSIsNull (info))
  {
    gchar * canonicalized;

    canonicalized = g_canonicalize_filename (CSSourceInfoGetPath (info), "/");
    g_strlcpy (details->file_name, canonicalized, sizeof (details->file_name));
    g_free (canonicalized);
    details->line_number = CSSourceInfoGetLineNumber (info);
    details->column = CSSourceInfoGetColumn (info);
  }
  else
  {
    details->file_name[0] = '\0';
    details->line_number = 0;
    details->column = 0;
  }

  g_rw_lock_reader_unlock (&self->rwlock);

  if (name == NULL &&
      !resin_darwin_symbolicator_synthesize_details_from_address (self, address,
          details))
  {
    g_sprintf (details->symbol_name, "0x%zx",
        (size_t) ((unsigned long long) details->address - owner_base));
  }

  return TRUE;
}

gchar *
resin_darwin_symbolicator_name_from_address (ResinDarwinSymbolicator * self,
                                           ResinAddress address)
{
  gchar * result = NULL;
  CSSymbolRef symbol;
  const char * name;

  g_rw_lock_reader_lock (&self->rwlock);

  symbol = CSSymbolicatorGetSymbolWithAddressAtTime (self->handle, address,
      kCSNow);
  if (CSIsNull (symbol))
    goto beach;

  name = CSSymbolGetName (symbol);
  if (name != NULL)
  {
    result = g_strdup (name);
  }
  else
  {
    CSSymbolOwnerRef owner;

    owner = CSSymbolGetSymbolOwner (symbol);

    result = g_strdup_printf ("0x%lx", (long) ((unsigned long long) address -
        CSSymbolOwnerGetBaseAddress (owner)));
  }

beach:
  g_rw_lock_reader_unlock (&self->rwlock);

  return result;
}

ResinAddress
resin_darwin_symbolicator_find_function (ResinDarwinSymbolicator * self,
                                       const gchar * name)
{
  __block ResinAddress result = 0;

  resin_darwin_symbolicator_foreach_symbol_with_name (self, name,
      ^(CSSymbolRef symbol)
  {
    if (result == 0 && CSSymbolIsFunction (symbol))
      result = resin_cs_symbol_address (symbol);
    return 0;
  });

  return result;
}

ResinAddress *
resin_darwin_symbolicator_find_functions_named (ResinDarwinSymbolicator * self,
                                              const gchar * name,
                                              gsize * len)
{
  GArray * result;

  result = g_array_new (FALSE, FALSE, sizeof (ResinAddress));

  resin_darwin_symbolicator_foreach_symbol_with_name (self, name,
      ^(CSSymbolRef symbol)
  {
    if (CSSymbolIsFunction (symbol))
    {
      ResinAddress address = resin_cs_symbol_address (symbol);
      g_array_append_val (result, address);
    }
    return 0;
  });

  *len = result->len;

  return (ResinAddress *) g_array_free (result, FALSE);
}

ResinAddress *
resin_darwin_symbolicator_find_functions_matching (ResinDarwinSymbolicator * self,
                                                 const gchar * str,
                                                 gsize * len)
{
  GArray * result;
  GPatternSpec * pspec;

  result = g_array_new (FALSE, FALSE, sizeof (ResinAddress));

  pspec = g_pattern_spec_new (str);

  g_rw_lock_reader_lock (&self->rwlock);

  CSSymbolicatorForeachSymbolAtTime (self->handle, kCSNow,
      ^(CSSymbolRef symbol)
  {
    if (CSSymbolIsFunction (symbol))
    {
      const char * name = CSSymbolGetName (symbol);
      if (name != NULL && g_pattern_match_string (pspec, name))
      {
        ResinAddress address = resin_cs_symbol_address (symbol);
        g_array_append_val (result, address);
      }
    }
    return 0;
  });

  g_rw_lock_reader_unlock (&self->rwlock);

  g_pattern_spec_free (pspec);

  *len = result->len;

  return (ResinAddress *) g_array_free (result, FALSE);
}

gboolean
_resin_darwin_symbolicator_add_modules (ResinDarwinSymbolicator * self,
                                      GPtrArray * paths)
{
  __block gboolean found_all = TRUE;
  CSSymbolicatorRef snapshot;
  guint i;

  snapshot = CSSymbolicatorCreateWithTask (self->task);

  g_rw_lock_writer_lock (&self->rwlock);

  for (i = 0; i != paths->len; i++)
  {
    __block gboolean found = FALSE;

    CSSymbolicatorForeachSymbolOwnerWithPathAtTime (snapshot,
        g_ptr_array_index (paths, i), kCSNow,
        ^(CSSymbolOwnerRef owner)
    {
      CSSymbolicatorAddSymbolOwner (self->handle, owner);
      found = TRUE;
      return 0;
    });

    found_all = found_all && found;
  }

  g_clear_object (&self->modules);
  g_hash_table_remove_all (self->functions);

  g_rw_lock_writer_unlock (&self->rwlock);

  CSRelease (snapshot);

  return found_all;
}

static void
resin_darwin_symbolicator_foreach_symbol_with_name (ResinDarwinSymbolicator * self,
                                                  const gchar * name,
                                                  CSEachSymbolBlock block)
{
  g_rw_lock_reader_lock (&self->rwlock);

  if (resin_is_c_identifier (name))
  {
    CSEachSymbolBlock block_if_named;
    gchar * c_name;

    block_if_named = ^(CSSymbolRef symbol)
    {
      if (g_strcmp0 (CSSymbolGetName (symbol), name) != 0)
        return 0;
      return block (symbol);
    };

    c_name = g_strconcat ("_", name, NULL);
    CSSymbolicatorForeachSymbolWithMangledNameAtTime (self->handle, c_name,
        kCSNow, block_if_named);
    g_free (c_name);

    CSSymbolicatorForeachSymbolWithMangledNameAtTime (self->handle, name,
        kCSNow, block_if_named);
  }
  else
  {
    CSSymbolicatorForeachSymbolWithNameAtTime (self->handle, name, kCSNow,
        block);
  }

  g_rw_lock_reader_unlock (&self->rwlock);
}

static gboolean
resin_is_c_identifier (const gchar * name)
{
  const gchar * p;

  if (name[0] == '\0')
    return FALSE;

  for (p = name; *p != '\0'; p++)
  {
    if (!g_ascii_isalnum (*p) && *p != '_' && *p != '$')
      return FALSE;
  }

  return TRUE;
}

static gboolean
resin_darwin_symbolicator_synthesize_details_from_address (
    ResinDarwinSymbolicator * self,
    ResinAddress address,
    ResinDebugSymbolDetails * details)
{
  gboolean success = FALSE;
  ResinModule * module = NULL;
  ResinMachoModule * macho_module;
  GArray * functions;
  ResinFunction key, * match;
  gchar * symbol_name = NULL;
  gboolean write_locked = FALSE;

  g_rw_lock_reader_lock (&self->rwlock);

retry:
  if (self->objc_resolver == NULL)
  {
    if (!write_locked)
      goto write_lock;

    ResinApiResolver * resolver = resin_api_resolver_make ("objc");
    if (resolver == NULL)
      goto beach;
    self->objc_resolver = resolver;
  }

  if (self->modules == NULL)
  {
    if (!write_locked)
      goto write_lock;

    self->modules = resin_module_map_new ();
  }

  module = resin_module_map_find (self->modules, address);
  if (module == NULL)
    goto beach;

  macho_module =
      _resin_native_module_get_macho_module (RESIN_NATIVE_MODULE (module));

  functions = resin_darwin_symbolicator_get_functions_for_module (
      self, macho_module, write_locked);
  if (functions == NULL)
    goto write_lock;

  key.address = resin_strip_code_address (address);
  key.size = 0;

  match = bsearch (&key, functions->data, functions->len, sizeof (ResinFunction),
      (GCompareFunc) resin_compare_functions);
  if (match == NULL)
    goto beach;

  symbol_name = _resin_objc_api_resolver_find_method_by_address (
      self->objc_resolver, match->address, module);
  if (symbol_name == NULL)
    goto beach;

  success = TRUE;

  details->address = address;
  g_strlcpy (details->symbol_name, symbol_name, sizeof (details->symbol_name));
  g_strlcpy (details->module_name, resin_module_get_name (module),
      sizeof (details->module_name));

beach:
  if (!success && module != NULL)
  {
    g_sprintf (details->symbol_name, "0x%zx (0x%zx)",
        (size_t) (address - macho_module->base_address),
        (size_t) (macho_module->preferred_address +
          (address - macho_module->base_address)));
    success = TRUE;
  }

  g_free (symbol_name);

  if (write_locked)
    g_rw_lock_writer_unlock (&self->rwlock);
  else
    g_rw_lock_reader_unlock (&self->rwlock);

  return success;

write_lock:
  g_assert (!write_locked);
  g_rw_lock_reader_unlock (&self->rwlock);
  g_rw_lock_writer_lock (&self->rwlock);
  write_locked = TRUE;
  goto retry;
}

static GArray *
resin_darwin_symbolicator_get_functions_for_module (ResinDarwinSymbolicator * self,
                                                  ResinMachoModule * module,
                                                  gboolean write_locked)
{
  GArray * functions;
  ResinCollectFunctionsOperation op;

  functions = g_hash_table_lookup (self->functions, module);
  if (functions != NULL)
    return functions;

  if (!write_locked)
    return NULL;

  functions = g_array_new (FALSE, FALSE, sizeof (ResinFunction));
  g_hash_table_insert (self->functions, module, functions);

  op.module = module;
  op.linkedit = module->image->data;
  op.functions = functions;

  resin_macho_module_enumerate_function_starts (module, resin_collect_functions,
      &op);

  return functions;
}

static gboolean
resin_collect_functions (const ResinMachoFunctionStartsDetails * details,
                       gpointer user_data)
{
  ResinCollectFunctionsOperation * op = user_data;
  GArray * functions = op->functions;
  const guint8 * p, * end;
  guint i, offset;

  p = GSIZE_TO_POINTER (details->vm_address);
  end = p + details->size;

  for (i = 0, offset = 0; p != end; i++)
  {
    guint64 delta;
    ResinFunction function;

    delta = resin_read_uleb128 (&p, end);
    if (delta == 0)
      break;

    if (i != 0)
    {
      ResinFunction * prev_function =
          &g_array_index (functions, ResinFunction, i - 1);
      prev_function->size = delta;
    }

    offset += delta;

    function.address = RESIN_ADDRESS (op->linkedit + offset);
    function.size = 0;
    g_array_append_val (functions, function);
  }

  if (functions->len != 0)
  {
    ResinFunction * last_function;
    ResinSectionFromAddressOperation sfa_op = { 0, };
    const ResinMachoSectionDetails * sect;

    last_function =
        &g_array_index (functions, ResinFunction, functions->len - 1);

    sfa_op.address = last_function->address;
    resin_macho_module_enumerate_sections (op->module,
        resin_get_section_from_address, &sfa_op);

    sect = &sfa_op.sect_details;
    last_function->size =
        (sect->vm_address + sect->size) - last_function->address;
  }

  return TRUE;
}

static gint
resin_compare_functions (const ResinFunction * key,
                       const ResinFunction * f)
{
  ResinAddress addr = key->address;

  if (addr >= f->address && addr < f->address + f->size)
    return 0;

  return (addr < f->address) ? -1 : 1;
}

static gboolean
resin_get_section_from_address (const ResinMachoSectionDetails * details,
                              gpointer user_data)
{
  ResinSectionFromAddressOperation * op = user_data;
  ResinAddress address = op->address;

  if (address >= details->vm_address &&
      address < details->vm_address + details->size)
  {
    op->sect_details = *details;
    return FALSE;
  }

  return TRUE;
}

static cpu_type_t
resin_cpu_type_to_darwin (ResinCpuType cpu_type)
{
  switch (cpu_type)
  {
    case RESIN_CPU_IA32:  return CPU_TYPE_I386;
    case RESIN_CPU_AMD64: return CPU_TYPE_X86_64;
    case RESIN_CPU_ARM:   return CPU_TYPE_ARM;
    case RESIN_CPU_ARM64: return CPU_TYPE_ARM64;
    default:
      break;
  }

  return CPU_TYPE_ANY;
}

static ResinAddress
resin_cs_symbol_address (CSSymbolRef symbol)
{
  uint64_t address;

  address = CSSymbolGetRange (symbol).location;

  if (CSSymbolIsThumb (symbol))
    address |= 1;

  if (CSSymbolIsFunction (symbol))
    address = resin_sign_code_address (address);

  return address;
}

static gboolean
resin_cs_ensure_library_loaded (void)
{
  static GOnce init_once = G_ONCE_INIT;

  g_once (&init_once, resin_cs_load_library, NULL);

  return GPOINTER_TO_SIZE (init_once.retval);
}

static gpointer
resin_cs_load_library (gpointer data)
{
  void * cf;

  /*
   * CoreFoundation must be loaded by the main thread, so we should avoid
   * loading it. This must be done by the user of kestrel-resin explicitly.
   */
  cf = dlopen ("/System/Library/Frameworks/"
      "CoreFoundation.framework/CoreFoundation",
      RTLD_LAZY | RTLD_GLOBAL | RTLD_NOLOAD);
  if (cf == NULL)
    return NULL;
  dlclose (cf);

  resin_cs = dlopen ("/System/Library/PrivateFrameworks/"
      "CoreSymbolication.framework/CoreSymbolication",
      RTLD_LAZY | RTLD_GLOBAL);
  if (resin_cs == NULL)
    goto api_error;

#define RESIN_TRY_ASSIGN(name) \
    G_PASTE (CS, name) = dlsym (resin_cs, G_STRINGIFY (G_PASTE (CS, name))); \
    if (G_PASTE (CS, name) == NULL) \
      goto api_error

  RESIN_TRY_ASSIGN (IsNull);
  RESIN_TRY_ASSIGN (Release);

  RESIN_TRY_ASSIGN (SymbolicatorCreateWithPathAndArchitecture);
  RESIN_TRY_ASSIGN (SymbolicatorCreateWithTask);
  RESIN_TRY_ASSIGN (SymbolicatorGetSymbolWithAddressAtTime);
  RESIN_TRY_ASSIGN (SymbolicatorGetSourceInfoWithAddressAtTime);
  RESIN_TRY_ASSIGN (SymbolicatorForeachSymbolAtTime);
  RESIN_TRY_ASSIGN (SymbolicatorForeachSymbolWithNameAtTime);
  RESIN_TRY_ASSIGN (SymbolicatorForeachSymbolWithMangledNameAtTime);
  RESIN_TRY_ASSIGN (SymbolicatorForeachSymbolOwnerWithPathAtTime);
  RESIN_TRY_ASSIGN (SymbolicatorAddSymbolOwner);

  RESIN_TRY_ASSIGN (SymbolGetName);
  RESIN_TRY_ASSIGN (SymbolGetRange);
  RESIN_TRY_ASSIGN (SymbolGetSymbolOwner);
  RESIN_TRY_ASSIGN (SymbolIsFunction);
  RESIN_TRY_ASSIGN (SymbolIsThumb);

  RESIN_TRY_ASSIGN (SymbolOwnerGetName);
  RESIN_TRY_ASSIGN (SymbolOwnerGetBaseAddress);

  RESIN_TRY_ASSIGN (SourceInfoGetPath);
  RESIN_TRY_ASSIGN (SourceInfoGetLineNumber);
  RESIN_TRY_ASSIGN (SourceInfoGetColumn);

#undef RESIN_TRY_ASSIGN

  _resin_register_destructor (resin_cs_unload_library);

  return GSIZE_TO_POINTER (TRUE);

api_error:
  {
    if (resin_cs != NULL)
    {
      dlclose (resin_cs);
      resin_cs = NULL;
    }

    return GSIZE_TO_POINTER (FALSE);
  }
}

static void
resin_cs_unload_library (void)
{
  dlclose (resin_cs);
  resin_cs = NULL;
}
