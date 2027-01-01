/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023-2024 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinprocess-priv.h"

#include "resin-init.h"
#include "resincloak.h"
#include "resinleb.h"
#include "resinmoduleregistry.h"
#ifdef G_OS_NONE
# include "resin/resinbarebone.h"
#endif

#ifdef HAVE_WINDOWS
# include <windows.h>
#endif

#ifndef HAVE_WINDOWS
# define RESIN_OS_LACKS_MODULE_LOOKUP_APIS 1
#endif

#if defined (G_OS_NONE)
/* No unwinder to consult. */
#elif defined (HAVE_WINDOWS)
/* Resolved inline through RtlLookupFunctionEntry(). */
#elif defined (HAVE_DARWIN)
# define RESIN_FUNCTION_RANGE_USES_COMPACT_UNWIND 1
#elif defined (HAVE_ARM)
# define RESIN_FUNCTION_RANGE_USES_EXIDX 1
#elif defined (HAVE_LINUX) || defined (HAVE_FREEBSD) || defined (HAVE_QNX)
# define RESIN_FUNCTION_RANGE_USES_DWARF 1
#endif

#ifdef RESIN_FUNCTION_RANGE_USES_COMPACT_UNWIND
# define RESIN_UNWIND_SECOND_LEVEL_REGULAR 2
# define RESIN_UNWIND_SECOND_LEVEL_COMPRESSED 3
# define RESIN_UNWIND_COMPRESSED_ENTRY_FUNC_OFFSET(entry) ((entry) & 0x00ffffff)
#endif

#ifdef RESIN_FUNCTION_RANGE_USES_DWARF
# define RESIN_DW_EH_PE_udata2 0x02
# define RESIN_DW_EH_PE_udata4 0x03
# define RESIN_DW_EH_PE_udata8 0x04
# define RESIN_DW_EH_PE_sdata2 0x0a
# define RESIN_DW_EH_PE_sdata4 0x0b
# define RESIN_DW_EH_PE_sdata8 0x0c
#endif

#ifdef RESIN_FUNCTION_RANGE_USES_EXIDX
# define RESIN_EXIDX_CANTUNWIND 1

typedef gsize _Unwind_Ptr;
#endif

typedef struct _ResinEmitThreadsContext ResinEmitThreadsContext;
#ifdef RESIN_OS_LACKS_MODULE_LOOKUP_APIS
typedef struct _ResinFindModuleByNameContext ResinFindModuleByNameContext;
typedef struct _ResinFindModuleByAddressContext ResinFindModuleByAddressContext;
#endif
#ifdef RESIN_FUNCTION_RANGE_USES_COMPACT_UNWIND
typedef struct _ResinDyldUnwindSections ResinDyldUnwindSections;
typedef struct _ResinUnwindInfoHeader ResinUnwindInfoHeader;
typedef struct _ResinUnwindInfoIndexEntry ResinUnwindInfoIndexEntry;
typedef struct _ResinUnwindInfoRegularPage ResinUnwindInfoRegularPage;
typedef struct _ResinUnwindInfoRegularEntry ResinUnwindInfoRegularEntry;
typedef struct _ResinUnwindInfoCompressedPage ResinUnwindInfoCompressedPage;
typedef int (* ResinDyldFindUnwindSectionsFunc) (void * addr,
    ResinDyldUnwindSections * info);
#endif
#ifdef RESIN_FUNCTION_RANGE_USES_DWARF
typedef struct _ResinDwarfEhBases ResinDwarfEhBases;
#endif
typedef struct _ResinFindFunctionRangeContext ResinFindFunctionRangeContext;
typedef struct _ResinEmitRangesContext ResinEmitRangesContext;

struct _ResinEmitThreadsContext
{
  ResinFoundThreadFunc func;
  gpointer user_data;
};

#ifdef RESIN_OS_LACKS_MODULE_LOOKUP_APIS
struct _ResinFindModuleByNameContext
{
  const gchar * name;
  ResinModule * module;
};

struct _ResinFindModuleByAddressContext
{
  ResinAddress address;
  ResinModule * module;
};
#endif

#ifdef RESIN_FUNCTION_RANGE_USES_COMPACT_UNWIND
struct _ResinDyldUnwindSections
{
  const void * mh;
  const void * dwarf_section;
  uintptr_t dwarf_section_length;
  const void * compact_unwind_section;
  uintptr_t compact_unwind_section_length;
};

struct _ResinUnwindInfoHeader
{
  guint32 version;
  guint32 common_encodings_array_section_offset;
  guint32 common_encodings_array_count;
  guint32 personality_array_section_offset;
  guint32 personality_array_count;
  guint32 index_section_offset;
  guint32 index_count;
};

struct _ResinUnwindInfoIndexEntry
{
  guint32 function_offset;
  guint32 second_level_pages_section_offset;
  guint32 lsda_index_array_section_offset;
};

struct _ResinUnwindInfoRegularPage
{
  guint32 kind;
  guint16 entry_page_offset;
  guint16 entry_count;
};

struct _ResinUnwindInfoRegularEntry
{
  guint32 function_offset;
  guint32 encoding;
};

struct _ResinUnwindInfoCompressedPage
{
  guint32 kind;
  guint16 entry_page_offset;
  guint16 entry_count;
  guint16 encodings_page_offset;
  guint16 encodings_count;
};
#endif

#ifdef RESIN_FUNCTION_RANGE_USES_DWARF
struct _ResinDwarfEhBases
{
  gpointer tbase;
  gpointer dbase;
  gpointer func;
};
#endif

struct _ResinFindFunctionRangeContext
{
  ResinAddress address;
  ResinMemoryRange * range;
  gboolean found;
};

struct _ResinEmitRangesContext
{
  ResinFoundRangeFunc func;
  gpointer user_data;
};

static gboolean resin_emit_thread_if_not_cloaked (
    const ResinThreadDetails * details, gpointer user_data);
static void resin_deinit_main_module (void);
#ifdef RESIN_OS_LACKS_MODULE_LOOKUP_APIS
static gboolean resin_try_resolve_module_by_name (ResinModule * module,
    gpointer user_data);
static gboolean resin_try_resolve_module_by_path (ResinModule * module,
    gpointer user_data);
static gboolean resin_module_names_match (const gchar * a, const gchar * b);
static gboolean resin_try_resolve_module_by_address (ResinModule * module,
    gpointer user_data);
#endif
static gboolean resin_find_function_range_from_unwind_info (
    gconstpointer address, ResinMemoryRange * range);
static gboolean resin_find_function_range_from_symbol (gconstpointer address,
    ResinMemoryRange * range);
static gboolean resin_store_symbol_range_if_containing (
    const ResinSymbolDetails * details, gpointer user_data);
#ifdef RESIN_FUNCTION_RANGE_USES_COMPACT_UNWIND
static ResinDyldFindUnwindSectionsFunc resin_get_dyld_find_unwind_sections (void);
#endif
#ifdef RESIN_FUNCTION_RANGE_USES_DWARF
static gsize resin_read_fde_function_size (const guint8 * fde);
static guint8 resin_query_cie_fde_encoding (const guint8 * cie,
    const guint8 * end);
static guint resin_dwarf_encoded_size (guint8 encoding);
static gsize resin_read_dwarf_value (const guint8 * value, guint8 encoding);
#endif
#ifdef RESIN_FUNCTION_RANGE_USES_EXIDX
static ResinAddress resin_decode_prel31 (const guint32 * slot);
#endif
static gboolean resin_emit_range_if_not_cloaked (const ResinRangeDetails * details,
    gpointer user_data);

static ResinTeardownRequirement resin_teardown_requirement =
    RESIN_TEARDOWN_REQUIREMENT_FULL;
static ResinCodeSigningPolicy resin_code_signing_policy = RESIN_CODE_SIGNING_OPTIONAL;

G_DEFINE_BOXED_TYPE (ResinThreadDetails, resin_thread_details,
                     resin_thread_details_copy, resin_thread_details_free)

#ifdef RESIN_FUNCTION_RANGE_USES_DWARF
extern const void * _Unwind_Find_FDE (const void * pc, ResinDwarfEhBases * bases);
#endif
#ifdef RESIN_FUNCTION_RANGE_USES_EXIDX
extern _Unwind_Ptr __gnu_Unwind_Find_exidx (_Unwind_Ptr pc, int * nrec);
#endif

ResinOS
resin_process_get_native_os (void)
{
#if defined (G_OS_NONE)
  return RESIN_OS_NONE;
#elif defined (HAVE_WINDOWS)
  return RESIN_OS_WINDOWS;
#elif defined (HAVE_MACOS)
  return RESIN_OS_MACOS;
#elif defined (HAVE_LINUX) && !defined (HAVE_ANDROID)
  return RESIN_OS_LINUX;
#elif defined (HAVE_IOS)
  return RESIN_OS_IOS;
#elif defined (HAVE_WATCHOS)
  return RESIN_OS_WATCHOS;
#elif defined (HAVE_TVOS)
  return RESIN_OS_TVOS;
#elif defined (HAVE_XROS)
  return RESIN_OS_XROS;
#elif defined (HAVE_ANDROID)
  return RESIN_OS_ANDROID;
#elif defined (HAVE_FREEBSD)
  return RESIN_OS_FREEBSD;
#elif defined (HAVE_QNX)
  return RESIN_OS_QNX;
#else
# error Unknown OS
#endif
}

ResinTeardownRequirement
resin_process_get_teardown_requirement (void)
{
  return resin_teardown_requirement;
}

void
resin_process_set_teardown_requirement (ResinTeardownRequirement requirement)
{
  resin_teardown_requirement = requirement;
}

ResinCodeSigningPolicy
resin_process_get_code_signing_policy (void)
{
  return resin_code_signing_policy;
}

void
resin_process_set_code_signing_policy (ResinCodeSigningPolicy policy)
{
  resin_code_signing_policy = policy;
}

/**
 * resin_process_modify_thread:
 * @thread_id: ID of thread to modify
 * @func: (scope call): function to apply the modifications
 * @user_data: data to pass to @func
 * @flags: flags to customize behavior
 *
 * Modifies a given thread by first pausing it, reading its state, and then
 * passing that to @func, followed by writing back the new state and then
 * resuming the thread. May also be used to inspect the current state without
 * modifying it.
 *
 * Returns: whether the modifications were successfully applied
 */

/**
 * resin_process_find_thread_by_id:
 * @thread_id: ID of the thread to find
 * @flags: flags specifying the desired level of detail
 *
 * Looks up a single thread by its ID. Unlike
 * [func@Resin.process_enumerate_threads], cloaked threads are not hidden: an
 * explicit lookup by ID always returns the thread if it exists.
 *
 * Returns: (nullable) (transfer full): the thread's #ResinThreadDetails, or %NULL
 * if no such thread exists
 */

/**
 * resin_process_enumerate_threads:
 * @func: (scope call): function called with #ResinThreadDetails
 * @user_data: data to pass to @func
 * @flags: flags specifying the desired level of detail
 *
 * Enumerates all threads, calling @func with #ResinThreadDetails about each
 * thread found.
 */
void
resin_process_enumerate_threads (ResinFoundThreadFunc func,
                               gpointer user_data,
                               ResinThreadFlags flags)
{
  ResinEmitThreadsContext ctx;

  ctx.func = func;
  ctx.user_data = user_data;
  _resin_process_enumerate_threads (resin_emit_thread_if_not_cloaked, &ctx, flags);
}

static gboolean
resin_emit_thread_if_not_cloaked (const ResinThreadDetails * details,
                                gpointer user_data)
{
  ResinEmitThreadsContext * ctx = user_data;

  if (resin_cloak_has_thread (details->id))
    return TRUE;

  return ctx->func (details, ctx->user_data);
}

/**
 * resin_process_get_main_module:
 *
 * Returns the module representing the main executable of the process.
 *
 * Returns: (transfer none): the main module
 */
ResinModule *
resin_process_get_main_module (void)
{
  static gsize cached_result = 0;

  if (g_once_init_enter (&cached_result))
  {
    ResinModule * result;

    resin_process_enumerate_modules (_resin_process_collect_main_module, &result);

    _resin_register_destructor (resin_deinit_main_module);

    g_once_init_leave (&cached_result, GPOINTER_TO_SIZE (result) + 1);
  }

  return GSIZE_TO_POINTER (cached_result - 1);
}

static void
resin_deinit_main_module (void)
{
  g_object_unref (resin_process_get_main_module ());
}

/**
 * resin_process_get_libc_module:
 *
 * Returns the module representing the C runtime library.
 *
 * Returns: (transfer none): the libc module
 */

/**
 * resin_process_find_module_by_name:
 * @name: name of a currently loaded module
 *
 * Finds a currently loaded module by name or filesystem path.
 *
 * Returns: (transfer full) (nullable): module matching @name, or %NULL if none
 *   was found
 */
#ifdef RESIN_OS_LACKS_MODULE_LOOKUP_APIS
ResinModule *
resin_process_find_module_by_name (const gchar * name)
{
  ResinFindModuleByNameContext ctx = {
    .name = name,
    .module = NULL
  };

  if (g_path_is_absolute (name))
    resin_process_enumerate_modules (resin_try_resolve_module_by_path, &ctx);
  else
    resin_process_enumerate_modules (resin_try_resolve_module_by_name, &ctx);

  return ctx.module;
}

static gboolean
resin_try_resolve_module_by_name (ResinModule * module,
                                gpointer user_data)
{
  ResinFindModuleByNameContext * ctx = user_data;

  if (resin_module_names_match (resin_module_get_name (module), ctx->name))
  {
    ctx->module = g_object_ref (module);
    return FALSE;
  }

  return TRUE;
}

static gboolean
resin_try_resolve_module_by_path (ResinModule * module,
                                gpointer user_data)
{
  ResinFindModuleByNameContext * ctx = user_data;

  if (resin_module_names_match (resin_module_get_path (module), ctx->name))
  {
    ctx->module = g_object_ref (module);
    return FALSE;
  }

  return TRUE;
}

static gboolean
resin_module_names_match (const gchar * a,
                        const gchar * b)
{
#ifdef G_OS_NONE
  if (strcmp (resin_barebone_query_platform (), "windows") == 0)
    return g_ascii_strcasecmp (a, b) == 0;
#endif
  return strcmp (a, b) == 0;
}
#endif

/**
 * resin_process_find_module_by_address:
 * @address: memory address potentially belonging to a module
 *
 * Determines which module @address belongs to, if any. Note that #ModuleMap is
 * more efficient for repeated lookups.
 *
 * Returns: (transfer full) (nullable): module containing @address, or %NULL if
 *   none was found
 */
#ifdef RESIN_OS_LACKS_MODULE_LOOKUP_APIS
ResinModule *
resin_process_find_module_by_address (ResinAddress address)
{
  ResinFindModuleByAddressContext ctx = {
    .address = resin_strip_code_address (address),
    .module = NULL
  };

  resin_process_enumerate_modules (resin_try_resolve_module_by_address, &ctx);

  return ctx.module;
}

static gboolean
resin_try_resolve_module_by_address (ResinModule * module,
                                   gpointer user_data)
{
  ResinFindModuleByAddressContext * ctx = user_data;
  const ResinMemoryRange * range;

  range = resin_module_get_range (module);

  if (RESIN_MEMORY_RANGE_INCLUDES (range, ctx->address))
  {
    ctx->module = g_object_ref (module);
    return FALSE;
  }

  return TRUE;
}
#endif

/**
 * resin_process_find_function_range:
 * @address: an address belonging to the function
 * @range: (out): the function's contiguous code range covering @address
 *
 * Resolves the code range that @address belongs to, derived from the platform's
 * unwind tables. A function whose body is split across several ranges (e.g. a
 * cold .text.unlikely fragment) is represented by one range per fragment; this
 * returns the one covering @address. Where no unwind information is available
 * (e.g. a leaf function, or a target lacking unwind tables altogether), the
 * containing symbol's bounds are used as a best-effort fallback.
 *
 * Returns: %TRUE if a range was found
 */
gboolean
resin_process_find_function_range (gconstpointer address,
                                 ResinMemoryRange * range)
{
#ifdef HAVE_DARWIN
  if (_resin_darwin_find_function_range_from_function_starts (address, range))
    return TRUE;
#endif

  if (resin_find_function_range_from_unwind_info (address, range))
    return TRUE;

  return resin_find_function_range_from_symbol (address, range);
}

static gboolean
resin_find_function_range_from_unwind_info (gconstpointer address,
                                          ResinMemoryRange * range)
{
#if defined (HAVE_WINDOWS) && GLIB_SIZEOF_VOID_P == 8
  PRUNTIME_FUNCTION function;
  DWORD64 image_base;

  function = RtlLookupFunctionEntry (GPOINTER_TO_SIZE (address), &image_base,
      NULL);
  if (function == NULL)
    return FALSE;

  range->base_address = image_base + function->BeginAddress;
# ifdef HAVE_ARM64
  {
    /*
     * On ARM64 the entry has no EndAddress; the function length (in 32-bit
     * words) lives either packed into UnwindData when its low two bits are
     * set, or in the .xdata record it points to otherwise.
     */
    DWORD unwind = function->UnwindData;
    guint32 length;

    if ((unwind & 0x3) != 0)
    {
      length = (unwind >> 2) & 0x7ff;
    }
    else
    {
      const DWORD * xdata = GSIZE_TO_POINTER (image_base + unwind);
      length = *xdata & 0x3ffff;
    }

    range->size = (gsize) length * sizeof (guint32);
  }
# else
  range->size = function->EndAddress - function->BeginAddress;
# endif

  return TRUE;
#elif defined (RESIN_FUNCTION_RANGE_USES_COMPACT_UNWIND)
  ResinDyldFindUnwindSectionsFunc find_unwind_sections;
  ResinDyldUnwindSections info;
  const guint8 * base;
  const ResinUnwindInfoHeader * header;
  const ResinUnwindInfoIndexEntry * index;
  guint32 target_offset, first_func, next_first_func, kind;
  guint i;
  const guint8 * page;
  gboolean found = FALSE;
  guint32 start = 0, end = 0;

  find_unwind_sections = resin_get_dyld_find_unwind_sections ();
  if (find_unwind_sections == NULL)
    return FALSE;

  if (!find_unwind_sections ((void *) address, &info))
    return FALSE;
  if (info.compact_unwind_section == NULL)
    return FALSE;

  base = info.compact_unwind_section;
  header = (const ResinUnwindInfoHeader *) base;
  if (header->version != 1 || header->index_count < 2)
    return FALSE;

  index = (const ResinUnwindInfoIndexEntry *)
      (base + header->index_section_offset);
  target_offset = (guint32) (RESIN_ADDRESS (address) - RESIN_ADDRESS (info.mh));

  for (i = 0; i + 1 != header->index_count; i++)
  {
    if (target_offset >= index[i].function_offset &&
        target_offset < index[i + 1].function_offset)
      break;
  }
  if (i + 1 == header->index_count ||
      index[i].second_level_pages_section_offset == 0)
    return FALSE;

  first_func = index[i].function_offset;
  next_first_func = index[i + 1].function_offset;
  page = base + index[i].second_level_pages_section_offset;
  kind = *(const guint32 *) page;

  if (kind == RESIN_UNWIND_SECOND_LEVEL_COMPRESSED)
  {
    const ResinUnwindInfoCompressedPage * ph =
        (const ResinUnwindInfoCompressedPage *) page;
    const guint32 * entries = (const guint32 *) (page + ph->entry_page_offset);
    guint e;

    for (e = 0; e != ph->entry_count; e++)
    {
      guint32 func = first_func +
          RESIN_UNWIND_COMPRESSED_ENTRY_FUNC_OFFSET (entries[e]);

      if (func > target_offset)
        break;

      start = func;
      end = next_first_func;
      if (e + 1 != ph->entry_count)
      {
        end = first_func +
            RESIN_UNWIND_COMPRESSED_ENTRY_FUNC_OFFSET (entries[e + 1]);
      }
      found = TRUE;
    }
  }
  else if (kind == RESIN_UNWIND_SECOND_LEVEL_REGULAR)
  {
    const ResinUnwindInfoRegularPage * ph =
        (const ResinUnwindInfoRegularPage *) page;
    const ResinUnwindInfoRegularEntry * entries =
        (const ResinUnwindInfoRegularEntry *) (page + ph->entry_page_offset);
    guint e;

    for (e = 0; e != ph->entry_count; e++)
    {
      if (entries[e].function_offset > target_offset)
        break;

      start = entries[e].function_offset;
      end = (e + 1 != ph->entry_count)
          ? entries[e + 1].function_offset
          : next_first_func;
      found = TRUE;
    }
  }

  if (!found)
    return FALSE;

  range->base_address = RESIN_ADDRESS (info.mh) + start;
  range->size = end - start;

  return TRUE;
#elif defined (RESIN_FUNCTION_RANGE_USES_DWARF)
  const guint8 * fde;
  ResinDwarfEhBases bases;
  gsize size;

  fde = _Unwind_Find_FDE (address, &bases);
  if (fde == NULL)
    return FALSE;

  size = resin_read_fde_function_size (fde);
  if (size == 0)
    return FALSE;

  range->base_address = RESIN_ADDRESS (bases.func);
  range->size = size;

  return TRUE;
#elif defined (RESIN_FUNCTION_RANGE_USES_EXIDX)
  ResinAddress pc = RESIN_ADDRESS (address);
  const guint32 * entries;
  int count, i, match;

  entries = (const guint32 *) __gnu_Unwind_Find_exidx (
      (_Unwind_Ptr) GPOINTER_TO_SIZE (address), &count);
  if (entries == NULL || count <= 0)
    return FALSE;

  match = -1;
  for (i = 0; i != count; i++)
  {
    if (resin_decode_prel31 (&entries[2 * i]) <= pc)
      match = i;
    else
      break;
  }
  if (match == -1 || match == count - 1)
    return FALSE;

  if (entries[2 * match + 1] == RESIN_EXIDX_CANTUNWIND)
    return FALSE;

  range->base_address = resin_decode_prel31 (&entries[2 * match]);
  range->size = resin_decode_prel31 (&entries[2 * (match + 1)]) -
      range->base_address;

  return TRUE;
#else
  return FALSE;
#endif
}

static gboolean
resin_find_function_range_from_symbol (gconstpointer address,
                                     ResinMemoryRange * range)
{
  ResinFindFunctionRangeContext ctx;
  ResinModule * module;

  module = resin_process_find_module_by_address (RESIN_ADDRESS (address));
  if (module == NULL)
    return FALSE;

  ctx.address = RESIN_ADDRESS (address);
  ctx.range = range;
  ctx.found = FALSE;

  resin_module_enumerate_symbols (module, resin_store_symbol_range_if_containing,
      &ctx);

  g_object_unref (module);

  return ctx.found;
}

static gboolean
resin_store_symbol_range_if_containing (const ResinSymbolDetails * details,
                                      gpointer user_data)
{
  ResinFindFunctionRangeContext * ctx = user_data;

  if (details->size <= 0)
    return TRUE;

  if (ctx->address < details->address ||
      ctx->address >= details->address + details->size)
    return TRUE;

  ctx->range->base_address = details->address;
  ctx->range->size = details->size;
  ctx->found = TRUE;

  return FALSE;
}

#ifdef RESIN_FUNCTION_RANGE_USES_COMPACT_UNWIND

static ResinDyldFindUnwindSectionsFunc
resin_get_dyld_find_unwind_sections (void)
{
  static gsize cached_func = 0;

  if (g_once_init_enter (&cached_func))
  {
    ResinAddress func = resin_module_find_global_export_by_name (
        "_dyld_find_unwind_sections");

    g_once_init_leave (&cached_func, (func != 0) ? func : 1);
  }

  if (cached_func == 1)
    return NULL;

  return RESIN_POINTER_TO_FUNCPTR (ResinDyldFindUnwindSectionsFunc,
      GSIZE_TO_POINTER (cached_func));
}

#endif

#ifdef RESIN_FUNCTION_RANGE_USES_DWARF

static gsize
resin_read_fde_function_size (const guint8 * fde)
{
  const guint8 * cursor = fde;
  guint32 length;
  const guint8 * cie;
  guint8 encoding;

  length = *(const guint32 *) cursor;
  cursor += sizeof (guint32);
  if (length == G_MAXUINT32)
    return 0;

  cie = cursor - *(const guint32 *) cursor;
  cursor += sizeof (guint32);

  encoding = resin_query_cie_fde_encoding (cie, fde);

  cursor += resin_dwarf_encoded_size (encoding);

  return resin_read_dwarf_value (cursor, encoding);
}

static guint8
resin_query_cie_fde_encoding (const guint8 * cie,
                            const guint8 * end)
{
  const guint8 * cursor = cie + sizeof (guint32) + sizeof (guint32);
  guint8 version = *cursor++;
  const gchar * augmentation = (const gchar *) cursor;

  cursor += strlen (augmentation) + 1;
  resin_skip_leb128 (&cursor, end);
  resin_skip_leb128 (&cursor, end);
  if (version == 1)
    cursor++;
  else
    resin_skip_leb128 (&cursor, end);

  if (augmentation[0] != 'z')
    return 0;

  resin_skip_leb128 (&cursor, end);

  for (augmentation++; *augmentation != '\0'; augmentation++)
  {
    switch (*augmentation)
    {
      case 'L':
        cursor++;
        break;
      case 'P':
        cursor += 1 + resin_dwarf_encoded_size (*cursor);
        break;
      case 'R':
        return *cursor;
    }
  }

  return 0;
}

static guint
resin_dwarf_encoded_size (guint8 encoding)
{
  switch (encoding & 0x0f)
  {
    case RESIN_DW_EH_PE_udata2:
    case RESIN_DW_EH_PE_sdata2:
      return 2;
    case RESIN_DW_EH_PE_udata4:
    case RESIN_DW_EH_PE_sdata4:
      return 4;
    case RESIN_DW_EH_PE_udata8:
    case RESIN_DW_EH_PE_sdata8:
      return 8;
    default:
      return sizeof (gpointer);
  }
}

static gsize
resin_read_dwarf_value (const guint8 * value,
                      guint8 encoding)
{
  switch (encoding & 0x0f)
  {
    case RESIN_DW_EH_PE_udata2:
    case RESIN_DW_EH_PE_sdata2:
      return *(const guint16 *) value;
    case RESIN_DW_EH_PE_udata4:
    case RESIN_DW_EH_PE_sdata4:
      return *(const guint32 *) value;
    case RESIN_DW_EH_PE_udata8:
    case RESIN_DW_EH_PE_sdata8:
      return *(const guint64 *) value;
    default:
      return *(const gsize *) value;
  }
}

#endif

#ifdef RESIN_FUNCTION_RANGE_USES_EXIDX

static ResinAddress
resin_decode_prel31 (const guint32 * slot)
{
  gint32 offset = (gint32) (*slot << 1) >> 1;

  return RESIN_ADDRESS (slot) + offset;
}

#endif

/**
 * resin_process_enumerate_modules:
 * @func: (scope call): function called with #ResinModule
 * @user_data: data to pass to @func
 *
 * Enumerates modules loaded right now, calling @func with each #ResinModule
 * found.
 */
void
resin_process_enumerate_modules (ResinFoundModuleFunc func,
                               gpointer user_data)
{
  resin_module_registry_enumerate_modules (resin_module_registry_obtain (), func,
      user_data);
}

/**
 * resin_process_enumerate_ranges:
 * @prot: bitfield specifying the minimum protection
 * @func: (scope call): function called with #ResinRangeDetails
 * @user_data: data to pass to @func
 *
 * Enumerates memory ranges satisfying @prot, calling @func with
 * #ResinRangeDetails about each such range found.
 */
void
resin_process_enumerate_ranges (ResinPageProtection prot,
                              ResinFoundRangeFunc func,
                              gpointer user_data)
{
  ResinEmitRangesContext ctx;

  ctx.func = func;
  ctx.user_data = user_data;
  _resin_process_enumerate_ranges (prot, resin_emit_range_if_not_cloaked, &ctx);
}

static gboolean
resin_emit_range_if_not_cloaked (const ResinRangeDetails * details,
                               gpointer user_data)
{
  ResinEmitRangesContext * ctx = user_data;
  GArray * sub_ranges;

  sub_ranges = resin_cloak_clip_range (details->range);
  if (sub_ranges != NULL)
  {
    gboolean carry_on = TRUE;
    ResinRangeDetails sub_details;
    guint i;

    sub_details.protection = details->protection;
    sub_details.file = details->file;

    for (i = 0; i != sub_ranges->len && carry_on; i++)
    {
      sub_details.range = &g_array_index (sub_ranges, ResinMemoryRange, i);

      carry_on = ctx->func (&sub_details, ctx->user_data);
    }

    g_array_free (sub_ranges, TRUE);

    return carry_on;
  }

  return ctx->func (details, ctx->user_data);
}

/**
 * resin_process_enumerate_malloc_ranges:
 * @func: (scope call): function called with #ResinMallocRangeDetails
 * @user_data: data to pass to @func
 *
 * Enumerates individual memory allocations known to the system heap, calling
 * @func with #ResinMallocRangeDetails about each range found.
 */

const gchar *
resin_code_signing_policy_to_string (ResinCodeSigningPolicy policy)
{
  switch (policy)
  {
    case RESIN_CODE_SIGNING_OPTIONAL: return "optional";
    case RESIN_CODE_SIGNING_REQUIRED: return "required";
  }

  g_assert_not_reached ();
  return NULL;
}

ResinThreadDetails *
resin_thread_details_copy (const ResinThreadDetails * details)
{
  ResinThreadDetails * d;

  d = g_slice_dup (ResinThreadDetails, details);
  d->name = g_strdup (details->name);

  return d;
}

void
resin_thread_details_free (ResinThreadDetails * details)
{
  if (details == NULL)
    return;

  g_free ((gpointer) details->name);
  g_slice_free (ResinThreadDetails, details);
}
