/*
 * Copyright (C) 2017-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2020 Matt Oh <oh.jeongwook@gmail.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinsymbolutil.h"

#include "resin-init.h"
#include "resinmodule-elf.h"

#include <dlfcn.h>
#include <dwarf.h>
#include <libdwarf.h>
#include <strings.h>

#define RESIN_MAX_CACHE_AGE (0.5)

typedef struct _ResinModuleEntry ResinModuleEntry;

typedef struct _ResinNearestSymbolDetails ResinNearestSymbolDetails;
typedef struct _ResinDwarfSymbolDetails ResinDwarfSymbolDetails;
typedef struct _ResinDwarfSourceDetails ResinDwarfSourceDetails;
typedef struct _ResinFindCuDieOperation ResinFindCuDieOperation;
typedef struct _ResinFindSymbolOperation ResinFindSymbolOperation;

typedef struct _ResinCuDieDetails ResinCuDieDetails;
typedef struct _ResinDieDetails ResinDieDetails;

typedef gboolean (* ResinFoundCuDieFunc) (const ResinCuDieDetails * details,
    gpointer user_data);
typedef gboolean (* ResinFoundDieFunc) (const ResinDieDetails * details,
    gpointer user_data);

struct _ResinModuleEntry
{
  ResinElfModule * module;
  Dwarf_Debug dbg;
  gboolean collected;
};

struct _ResinNearestSymbolDetails
{
  const gchar * name;
  gpointer address;
};

struct _ResinDwarfSymbolDetails
{
  gchar * name;
  guint line_number;
};

struct _ResinDwarfSourceDetails
{
  gchar * path;
  guint line_number;
  guint column;
};

struct _ResinFindCuDieOperation
{
  Dwarf_Addr needle;
  gboolean found;
  Dwarf_Off cu_die_offset;
};

struct _ResinFindSymbolOperation
{
  ResinAddress needle;
  ResinDwarfSymbolDetails * symbol;
  ResinAddress closest_address;
};

struct _ResinCuDieDetails
{
  Dwarf_Die cu_die;

  Dwarf_Debug dbg;
};

struct _ResinDieDetails
{
  Dwarf_Die die;
  Dwarf_Half tag;

  Dwarf_Debug dbg;
};

static gboolean resin_find_nearest_symbol_by_address (gpointer address,
    ResinNearestSymbolDetails * nearest);
static ResinModuleEntry * resin_module_entry_from_address (gpointer address,
    ResinNearestSymbolDetails * nearest);
static ResinModuleEntry * resin_module_entry_from_module (ResinModule * module);

static GHashTable * resin_get_function_addresses (void);
static GHashTable * resin_get_address_symbols (void);
static void resin_maybe_refresh_symbol_caches (void);
static gboolean resin_collect_module_functions (ResinModule * module,
    gpointer user_data);
static gboolean resin_collect_symbol_if_function (
    const ResinElfSymbolDetails * details, gpointer user_data);

static void resin_symbol_util_ensure_initialized (void);
static void resin_symbol_util_deinitialize (void);

static Dwarf_Die resin_find_cu_die_by_virtual_address (Dwarf_Debug dbg,
    Dwarf_Addr address);
static gboolean resin_store_cu_die_offset_if_containing_address (
    const ResinCuDieDetails * details, ResinFindCuDieOperation * op);
static gboolean resin_find_symbol_by_virtual_address (Dwarf_Debug dbg,
    Dwarf_Die cu_die, Dwarf_Addr address, ResinDwarfSymbolDetails * details);
static gboolean resin_collect_die_if_closest_so_far (
    const ResinDieDetails * details, ResinFindSymbolOperation * op);
static gboolean resin_find_line_by_virtual_address (Dwarf_Debug dbg,
    Dwarf_Die cu_die, Dwarf_Addr address, guint symbol_line_number,
    ResinDwarfSourceDetails * details);

static void resin_enumerate_cu_dies (Dwarf_Debug dbg, gboolean is_info,
    ResinFoundCuDieFunc func, gpointer user_data);
static void resin_enumerate_dies (Dwarf_Debug dbg, Dwarf_Die die,
    ResinFoundDieFunc func, gpointer user_data);
static gboolean resin_enumerate_dies_recurse (Dwarf_Debug dbg, Dwarf_Die die,
    ResinFoundDieFunc func, gpointer user_data);

static gboolean resin_read_die_name (Dwarf_Debug dbg, Dwarf_Die die,
    gchar ** name);
static gboolean resin_read_attribute_location (Dwarf_Debug dbg, Dwarf_Die die,
    Dwarf_Half id, Dwarf_Addr * address);
static gboolean resin_read_attribute_address (Dwarf_Debug dbg, Dwarf_Die die,
    Dwarf_Half id, Dwarf_Addr * address);
static gboolean resin_read_attribute_uint (Dwarf_Debug dbg, Dwarf_Die die,
    Dwarf_Half id, Dwarf_Unsigned * value);

static gint resin_compare_pointers (gconstpointer a, gconstpointer b);

G_LOCK_DEFINE_STATIC (resin_symbol_util);
static GHashTable * resin_module_entries = NULL;
static GHashTable * resin_function_addresses = NULL;
static GHashTable * resin_address_symbols = NULL;
static GTimer * resin_cache_timer = NULL;

gboolean
resin_symbol_details_from_address (gpointer address,
                                 ResinDebugSymbolDetails * details)
{
  gboolean success;
  ResinModuleEntry * entry;
  ResinNearestSymbolDetails nearest;
  Dwarf_Addr file_address;
  Dwarf_Die cu_die;
  ResinDwarfSymbolDetails symbol;
  ResinDwarfSourceDetails source;
  gchar * str, * canonicalized;

  success = FALSE;

  G_LOCK (resin_symbol_util);

  entry = resin_module_entry_from_address (address, &nearest);
  if (entry == NULL)
    goto entry_not_found;
  if (entry->dbg == NULL)
    goto no_debug_info;

  file_address = resin_elf_module_translate_to_offline (entry->module,
      RESIN_ADDRESS (address));

  cu_die = resin_find_cu_die_by_virtual_address (entry->dbg, file_address);
  if (cu_die == NULL)
    goto cu_die_not_found;

  if (!resin_find_symbol_by_virtual_address (entry->dbg, cu_die, file_address,
      &symbol))
    goto symbol_not_found;

  if (!resin_find_line_by_virtual_address (entry->dbg, cu_die, file_address,
      symbol.line_number, &source))
    goto line_not_found;

  details->address = RESIN_ADDRESS (address);

  str = g_path_get_basename (resin_elf_module_get_source_path (entry->module));
  g_strlcpy (details->module_name, str, sizeof (details->module_name));
  g_free (str);
  g_strlcpy (details->symbol_name, symbol.name, sizeof (details->symbol_name));

  canonicalized = g_canonicalize_filename (source.path, "/");
  g_strlcpy (details->file_name, canonicalized, sizeof (details->file_name));
  details->line_number = source.line_number;
  details->column = source.column;

  success = TRUE;

  g_free (canonicalized);
  g_free (source.path);

line_not_found:
  g_free (symbol.name);

symbol_not_found:
  dwarf_dealloc (entry->dbg, cu_die, DW_DLA_DIE);

cu_die_not_found:
  if (!success)
    goto no_debug_info;

entry_not_found:
  G_UNLOCK (resin_symbol_util);

  return success;

no_debug_info:
  {
    gsize offset;

    details->address = RESIN_ADDRESS (address);

    str = g_path_get_basename (resin_elf_module_get_source_path (entry->module));
    g_strlcpy (details->module_name, str, sizeof (details->module_name));
    g_free (str);

    if (nearest.name == NULL)
      resin_find_nearest_symbol_by_address (address, &nearest);

    if (nearest.name != NULL)
    {
      offset = GPOINTER_TO_SIZE (address) - GPOINTER_TO_SIZE (nearest.address);

      if (offset == 0)
      {
        g_strlcpy (details->symbol_name, nearest.name,
            sizeof (details->symbol_name));
      }
      else
      {
        g_snprintf (details->symbol_name, sizeof (details->symbol_name),
            "%s+0x%" G_GSIZE_MODIFIER "x", nearest.name, offset);
      }
    }
    else
    {
      offset = details->address -
          resin_elf_module_get_base_address (entry->module);

      g_snprintf (details->symbol_name, sizeof (details->symbol_name),
          "0x%" G_GSIZE_MODIFIER "x", offset);
    }

    details->file_name[0] = '\0';
    details->line_number = 0;
    details->column = 0;

    G_UNLOCK (resin_symbol_util);

    return TRUE;
  }
}

gchar *
resin_symbol_name_from_address (gpointer address)
{
  ResinDwarfSymbolDetails symbol;
  ResinModuleEntry * entry;
  ResinNearestSymbolDetails nearest;
  Dwarf_Addr file_address;
  Dwarf_Die cu_die;

  symbol.name = NULL;

  G_LOCK (resin_symbol_util);

  entry = resin_module_entry_from_address (address, &nearest);
  if (entry == NULL)
    goto entry_not_found;
  if (entry->dbg == NULL)
    goto no_debug_info;

  file_address = resin_elf_module_translate_to_offline (entry->module,
      RESIN_ADDRESS (address));

  cu_die = resin_find_cu_die_by_virtual_address (entry->dbg, file_address);
  if (cu_die == NULL)
    goto cu_die_not_found;

  resin_find_symbol_by_virtual_address (entry->dbg, cu_die, file_address,
      &symbol);

  dwarf_dealloc (entry->dbg, cu_die, DW_DLA_DIE);

cu_die_not_found:
  if (symbol.name == NULL)
    goto no_debug_info;

entry_not_found:
  G_UNLOCK (resin_symbol_util);

  return symbol.name;

no_debug_info:
  {
    gsize offset;

    if (nearest.name == NULL)
      resin_find_nearest_symbol_by_address (address, &nearest);

    if (nearest.name != NULL)
    {
      offset = GPOINTER_TO_SIZE (address) - GPOINTER_TO_SIZE (nearest.address);

      if (offset == 0)
      {
        symbol.name = g_strdup (nearest.name);
      }
      else
      {
        symbol.name = g_strdup_printf ("%s+0x%" G_GSIZE_MODIFIER "x",
            nearest.name, offset);
      }
    }
    else
    {
      offset = GPOINTER_TO_SIZE (address) -
          resin_elf_module_get_base_address (entry->module);

      symbol.name = g_strdup_printf ("0x%" G_GSIZE_MODIFIER "x", offset);
    }

    G_UNLOCK (resin_symbol_util);

    return symbol.name;
  }
}

gpointer
resin_find_function (const gchar * name)
{
  gpointer address;
  GArray * addresses;

  address = NULL;

  G_LOCK (resin_symbol_util);

  addresses = g_hash_table_lookup (resin_get_function_addresses (), name);

  if (addresses != NULL)
  {
    address = g_array_index (addresses, gpointer, 0);
  }

  G_UNLOCK (resin_symbol_util);

  return address;
}

static gboolean
resin_find_nearest_symbol_by_address (gpointer address,
                                    ResinNearestSymbolDetails * nearest)
{
  GHashTable * table;
  ResinElfSymbolDetails * details;
  GHashTableIter iter;
  gpointer value;

  table = resin_get_address_symbols ();

  details = g_hash_table_lookup (table, address);
  if (details != NULL)
  {
    nearest->name = details->name;
    nearest->address = address;
    return TRUE;
  }

  g_hash_table_iter_init (&iter, table);
  while (g_hash_table_iter_next (&iter, NULL, &value))
  {
    ResinElfSymbolDetails * current_symbol = value;

    if (current_symbol->address > RESIN_ADDRESS (address))
      continue;

    if (current_symbol->address + current_symbol->size <= RESIN_ADDRESS (address))
    {
      continue;
    }

    nearest->address = GSIZE_TO_POINTER (current_symbol->address);
    nearest->name = current_symbol->name;
    return TRUE;
  }

  return FALSE;
}

GArray *
resin_find_functions_named (const gchar * name)
{
  GArray * result, * addresses;

  result = g_array_new (FALSE, FALSE, sizeof (gpointer));

  G_LOCK (resin_symbol_util);

  addresses = g_hash_table_lookup (resin_get_function_addresses (), name);

  if (addresses != NULL)
  {
    g_array_append_vals (result, addresses->data, addresses->len);
  }

  G_UNLOCK (resin_symbol_util);

  return result;
}

GArray *
resin_find_functions_matching (const gchar * str)
{
  GArray * matches;
  GHashTable * seen;
  GPatternSpec * pspec;
  GHashTableIter iter;
  gpointer key, value;

  matches = g_array_new (FALSE, FALSE, sizeof (gpointer));
  seen = g_hash_table_new (NULL, NULL);
  pspec = g_pattern_spec_new (str);

  G_LOCK (resin_symbol_util);

  g_hash_table_iter_init (&iter, resin_get_function_addresses ());
  while (g_hash_table_iter_next (&iter, &key, &value))
  {
    const gchar * name = key;
    GArray * addresses = value;

    if (g_pattern_match_string (pspec, name))
    {
      guint i;

      for (i = 0; i != addresses->len; i++)
      {
        gpointer address;

        address = g_array_index (addresses, gpointer, i);

        if (!g_hash_table_contains (seen, address))
        {
          g_array_append_val (matches, address);

          g_hash_table_add (seen, address);
        }
      }
    }
  }

  G_UNLOCK (resin_symbol_util);

  g_array_sort (matches, resin_compare_pointers);

  g_pattern_spec_free (pspec);
  g_hash_table_unref (seen);

  return matches;
}

gboolean
resin_load_symbols (const gchar * path)
{
  return FALSE;
}

static ResinModuleEntry *
resin_module_entry_from_address (gpointer address,
                               ResinNearestSymbolDetails * nearest)
{
  ResinModuleEntry * entry;
  ResinModule * module;

  nearest->name = NULL;
  nearest->address = NULL;

  module = resin_process_find_module_by_address (RESIN_ADDRESS (address));
  if (module == NULL)
    return NULL;

  entry = resin_module_entry_from_module (module);

  g_object_unref (module);

  if (entry == NULL)
    return NULL;

  if (entry->dbg == NULL)
  {
    Dl_info dl_info;

    if (dladdr (address, &dl_info) != 0)
    {
      nearest->name = dl_info.dli_sname;
      nearest->address = dl_info.dli_saddr;
    }
  }

  return entry;
}

static ResinModuleEntry *
resin_module_entry_from_module (ResinModule * module)
{
  ResinModuleEntry * entry;
  const gchar * path;
  ResinElfModule * elf_module;
  Dwarf_Debug dbg;
  Dwarf_Error error;

  resin_symbol_util_ensure_initialized ();

  path = resin_module_get_path (module);

  entry = g_hash_table_lookup (resin_module_entries, path);
  if (entry != NULL)
    goto have_entry;

  elf_module = _resin_native_module_get_elf_module (RESIN_NATIVE_MODULE (module));

  dbg = NULL;
  error = NULL;
  if (dwarf_init_path (path, NULL, 0, DW_GROUPNUMBER_ANY, NULL, NULL, &dbg,
        &error) != DW_DLV_OK)
  {
    dwarf_dealloc (dbg, error, DW_DLA_ERROR);
    error = NULL;
  }

  entry = g_slice_new (ResinModuleEntry);
  entry->module = (elf_module != NULL) ? g_object_ref (elf_module) : NULL;
  entry->dbg = dbg;
  entry->collected = FALSE;

  g_hash_table_insert (resin_module_entries, g_strdup (path), entry);

have_entry:
  return (entry->module != NULL) ? entry : NULL;
}

static void
resin_module_entry_free (ResinModuleEntry * entry)
{
  if (entry->dbg != NULL)
    dwarf_finish (entry->dbg);

  if (entry->module != NULL)
    g_object_unref (entry->module);

  g_slice_free (ResinModuleEntry, entry);
}

static GHashTable *
resin_get_function_addresses (void)
{
  resin_maybe_refresh_symbol_caches ();
  return resin_function_addresses;
}

static GHashTable *
resin_get_address_symbols (void)
{
  resin_maybe_refresh_symbol_caches ();
  return resin_address_symbols;
}

static void
resin_maybe_refresh_symbol_caches (void)
{
  gboolean need_update;

  resin_symbol_util_ensure_initialized ();

  if (resin_cache_timer == NULL)
  {
    resin_cache_timer = g_timer_new ();

    need_update = TRUE;
  }
  else
  {
    need_update = g_timer_elapsed (resin_cache_timer, NULL) >= RESIN_MAX_CACHE_AGE;
  }

  if (need_update)
  {
    resin_process_enumerate_modules (resin_collect_module_functions, NULL);
  }
}

static gboolean
resin_collect_module_functions (ResinModule * module,
                              gpointer user_data)
{
  ResinModuleEntry * entry;

  entry = resin_module_entry_from_module (module);
  if (entry == NULL || entry->collected)
    return TRUE;

  resin_elf_module_enumerate_dynamic_symbols (entry->module,
      resin_collect_symbol_if_function, NULL);

  resin_elf_module_enumerate_symbols (entry->module,
      resin_collect_symbol_if_function, NULL);

  entry->collected = TRUE;

  return TRUE;
}

static gboolean
resin_collect_symbol_if_function (const ResinElfSymbolDetails * details,
                                gpointer user_data)
{
  const gchar * name;
  gpointer address;
  GArray * addresses;
  gboolean already_collected;
  ResinElfSymbolDetails * address_symbol;

  if (details->section == NULL || details->type != RESIN_ELF_SYMBOL_FUNC)
    return TRUE;

  name = details->name;
  address = GSIZE_TO_POINTER (details->address);

  already_collected = FALSE;

  addresses = g_hash_table_lookup (resin_function_addresses, name);
  if (addresses == NULL)
  {
    addresses = g_array_sized_new (FALSE, FALSE, sizeof (gpointer), 1);
    g_hash_table_insert (resin_function_addresses, g_strdup (name), addresses);
  }
  else
  {
    guint i;

    for (i = 0; i != addresses->len; i++)
    {
      if (g_array_index (addresses, gpointer, i) == address)
      {
        already_collected = TRUE;
        break;
      }
    }
  }

  if (!already_collected)
    g_array_append_val (addresses, address);

  address_symbol = g_hash_table_lookup (resin_address_symbols, address);
  if (address_symbol == NULL)
  {
    address_symbol = g_slice_new (ResinElfSymbolDetails);
    address_symbol->name = g_strdup (name);
    address_symbol->address = details->address;
    address_symbol->size = details->size;
    address_symbol->type = details->type;
    address_symbol->bind = details->bind;
    address_symbol->section = NULL;
    g_hash_table_insert (resin_address_symbols, address, address_symbol);
  }

  return TRUE;
}

static void
resin_function_addresses_free (GArray * addresses)
{
  g_array_free (addresses, TRUE);
}

static void
resin_address_symbols_value_free (ResinElfSymbolDetails * details)
{
  g_free ((gpointer) details->name);
  g_slice_free (ResinElfSymbolDetails, details);
}

static void
resin_symbol_util_ensure_initialized (void)
{
  if (resin_module_entries != NULL)
    return;

  resin_module_entries = g_hash_table_new_full (g_str_hash, g_str_equal, g_free,
      (GDestroyNotify) resin_module_entry_free);
  resin_function_addresses = g_hash_table_new_full (g_str_hash, g_str_equal,
      g_free, (GDestroyNotify) resin_function_addresses_free);
  resin_address_symbols = g_hash_table_new_full (g_direct_hash, g_direct_equal,
      NULL, (GDestroyNotify) resin_address_symbols_value_free);

  _resin_register_destructor (resin_symbol_util_deinitialize);
}

static void
resin_symbol_util_deinitialize (void)
{
  g_clear_pointer (&resin_cache_timer, g_timer_destroy);

  g_hash_table_unref (resin_address_symbols);
  resin_address_symbols = NULL;

  g_hash_table_unref (resin_function_addresses);
  resin_function_addresses = NULL;

  g_hash_table_unref (resin_module_entries);
  resin_module_entries = NULL;
}

static Dwarf_Die
resin_find_cu_die_by_virtual_address (Dwarf_Debug dbg,
                                    Dwarf_Addr address)
{
  Dwarf_Die result;
  ResinFindCuDieOperation op;

  op.needle = address;
  op.found = FALSE;
  op.cu_die_offset = 0;

  resin_enumerate_cu_dies (dbg, TRUE,
      (ResinFoundCuDieFunc) resin_store_cu_die_offset_if_containing_address, &op);

  if (!op.found)
    return NULL;

  result = NULL;
  dwarf_offdie_b (dbg, op.cu_die_offset, TRUE, &result, NULL);

  return result;
}

static gboolean
resin_store_cu_die_offset_if_containing_address (const ResinCuDieDetails * details,
                                               ResinFindCuDieOperation * op)
{
  Dwarf_Debug dbg = details->dbg;
  Dwarf_Die die = details->cu_die;
  Dwarf_Addr low_pc, high_pc;
  Dwarf_Attribute high_pc_attr;
  Dwarf_Attribute attribute = NULL;
  Dwarf_Half form;
  int res;
  Dwarf_Off ranges_offset;
  Dwarf_Half version, offset_size;
  Dwarf_Rnglists_Head rngl = NULL;

  if (resin_read_attribute_address (dbg, die, DW_AT_low_pc, &low_pc) &&
      dwarf_attr (die, DW_AT_high_pc, &high_pc_attr, NULL) == DW_DLV_OK)
  {
    Dwarf_Half form;

    dwarf_whatform (high_pc_attr, &form, NULL);
    if (form == DW_FORM_addr)
    {
      dwarf_formaddr (high_pc_attr, &high_pc, NULL);
    }
    else
    {
      Dwarf_Unsigned offset;

      dwarf_formudata (high_pc_attr, &offset, NULL);

      high_pc = low_pc + offset;
    }

    if (op->needle >= low_pc && op->needle < high_pc)
    {
      op->found = TRUE;
      dwarf_dieoffset (die, &op->cu_die_offset, NULL);
    }

    return !op->found;
  }

  if (dwarf_attr (die, DW_AT_ranges, &attribute, NULL) != DW_DLV_OK)
    goto skip;

  if (dwarf_whatform (attribute, &form, NULL) != DW_DLV_OK)
    goto skip;

  if (form == DW_FORM_rnglistx)
    res = dwarf_formudata (attribute, &ranges_offset, NULL);
  else
    res = dwarf_global_formref (attribute, &ranges_offset, NULL);
  if (res != DW_DLV_OK)
    goto skip;

  dwarf_get_version_of_die (die, &version, &offset_size);

  if (version >= 5)
  {
    Dwarf_Unsigned n, global_offset, i;

    if (dwarf_rnglists_get_rle_head (attribute, form, ranges_offset, &rngl, &n,
          &global_offset, NULL) != DW_DLV_OK)
      goto skip;

    for (i = 0; i != n; i++)
    {
      guint len, code;
      Dwarf_Unsigned raw_low_pc, raw_high_pc, low_pc, high_pc;
      Dwarf_Bool debug_addr_unavailable;

      if (dwarf_get_rnglists_entry_fields_a (rngl, i, &len, &code,
            &raw_low_pc, &raw_high_pc, &debug_addr_unavailable, &low_pc,
            &high_pc, NULL) != DW_DLV_OK)
        goto skip;

      if (code == DW_RLE_end_of_list)
        break;
      if (code == DW_RLE_base_address || code == DW_RLE_base_addressx)
        continue;
      if (code == debug_addr_unavailable)
        continue;

      if (op->needle >= low_pc && op->needle < high_pc)
      {
        op->found = TRUE;
        dwarf_dieoffset (die, &op->cu_die_offset, NULL);

        break;
      }
    }
  }
  else
  {
    Dwarf_Ranges * ranges;
    Dwarf_Signed n, i;

    if (dwarf_get_ranges_b (dbg, ranges_offset, die, NULL, &ranges, &n, NULL,
        NULL) != DW_DLV_OK)
      goto skip;

    for (i = 0; i != n; i++)
    {
      Dwarf_Ranges * range = &ranges[i];

      if (range->dwr_type != DW_RANGES_ENTRY)
        break;

      if (op->needle >= range->dwr_addr1 && op->needle < range->dwr_addr2)
      {
        op->found = TRUE;
        dwarf_dieoffset (die, &op->cu_die_offset, NULL);

        break;
      }
    }

    dwarf_dealloc_ranges (dbg, ranges, n);
  }

skip:
  g_clear_pointer (&rngl, dwarf_dealloc_rnglists_head);
  dwarf_dealloc (dbg, attribute, DW_DLA_ATTR);

  return !op->found;
}

static gboolean
resin_find_symbol_by_virtual_address (Dwarf_Debug dbg,
                                    Dwarf_Die cu_die,
                                    Dwarf_Addr address,
                                    ResinDwarfSymbolDetails * details)
{
  ResinFindSymbolOperation op;

  details->name = NULL;
  details->line_number = 0;

  op.needle = address;
  op.symbol = details;
  op.closest_address = 0;

  resin_enumerate_dies (dbg, cu_die,
      (ResinFoundDieFunc) resin_collect_die_if_closest_so_far, &op);

  return details->name != NULL;
}

static gboolean
resin_collect_die_if_closest_so_far (const ResinDieDetails * details,
                                   ResinFindSymbolOperation * op)
{
  Dwarf_Debug dbg = details->dbg;
  Dwarf_Die die = details->die;
  ResinDwarfSymbolDetails * symbol = op->symbol;
  Dwarf_Half tag;
  Dwarf_Addr address;

  if (dwarf_tag (die, &tag, NULL) != DW_DLV_OK)
    return TRUE;

  if (tag == DW_TAG_subprogram)
  {
    if (!resin_read_attribute_address (dbg, die, DW_AT_low_pc, &address))
      return TRUE;
  }
  else if (tag == DW_TAG_variable)
  {
    if (!resin_read_attribute_location (dbg, die, DW_AT_location, &address))
      return TRUE;
  }
  else
  {
    return TRUE;
  }

  if (op->needle < address)
    return TRUE;

  if (op->closest_address == 0 ||
      (op->needle - address) < (op->needle - op->closest_address))
  {
    Dwarf_Unsigned line_number;

    op->closest_address = address;

    g_clear_pointer (&symbol->name, g_free);
    resin_read_die_name (dbg, die, &symbol->name);

    if (resin_read_attribute_uint (dbg, die, DW_AT_decl_line, &line_number))
    {
      symbol->line_number = line_number;
    }
  }

  return TRUE;
}

static gboolean
resin_find_line_by_virtual_address (Dwarf_Debug dbg,
                                  Dwarf_Die cu_die,
                                  Dwarf_Addr address,
                                  guint symbol_line_number,
                                  ResinDwarfSourceDetails * details)
{
  gboolean success = FALSE;
  Dwarf_Small table_count;
  Dwarf_Line_Context line_context;
  Dwarf_Line * lines;
  Dwarf_Signed line_count, line_index;

  if (dwarf_srclines_b (cu_die, NULL, &table_count, &line_context, NULL)
      != DW_DLV_OK)
  {
    goto beach;
  }

  if (dwarf_srclines_from_linecontext (line_context, &lines, &line_count, NULL)
      != DW_DLV_OK)
  {
    goto beach;
  }

  for (line_index = 0; line_index != line_count; line_index++)
  {
    Dwarf_Line line = lines[line_index];
    Dwarf_Addr line_address;

    if (dwarf_lineaddr (line, &line_address, NULL) != DW_DLV_OK)
      continue;

    if (line_address >= address)
    {
      Dwarf_Unsigned line_number, column;
      char * path;

      if (dwarf_lineno (line, &line_number, NULL) != DW_DLV_OK)
        continue;

      if (line_number < symbol_line_number)
        continue;

      if (dwarf_lineoff_b (line, &column, NULL) != DW_DLV_OK)
        continue;

      if (dwarf_linesrc (line, &path, NULL) != DW_DLV_OK)
        continue;

      details->path = g_strdup (path);
      details->line_number = line_number;
      details->column = column;

      success = TRUE;

      dwarf_dealloc (dbg, path, DW_DLA_STRING);
      break;
    }
  }

beach:
  g_clear_pointer (&line_context, dwarf_srclines_dealloc_b);

  return success;
}

static void
resin_enumerate_cu_dies (Dwarf_Debug dbg,
                       gboolean is_info,
                       ResinFoundCuDieFunc func,
                       gpointer user_data)
{
  ResinCuDieDetails details;
  gboolean carry_on;

  details.dbg = dbg;

  carry_on = TRUE;

  while (TRUE)
  {
    Dwarf_Unsigned next_cu_header_offset;
    const Dwarf_Die no_die = NULL;

    if (dwarf_next_cu_header_d (dbg, is_info, NULL, NULL, NULL, NULL, NULL,
        NULL, NULL, NULL, &next_cu_header_offset, NULL, NULL) != DW_DLV_OK)
      break;

    if (!carry_on)
      continue;

    if (dwarf_siblingof_b (dbg, no_die, is_info, &details.cu_die, NULL)
        != DW_DLV_OK)
      continue;

    carry_on = func (&details, user_data);

    dwarf_dealloc (dbg, details.cu_die, DW_DLA_DIE);
  }
}

static void
resin_enumerate_dies (Dwarf_Debug dbg,
                    Dwarf_Die die,
                    ResinFoundDieFunc func,
                    gpointer user_data)
{
  resin_enumerate_dies_recurse (dbg, die, func, user_data);
}

static gboolean
resin_enumerate_dies_recurse (Dwarf_Debug dbg,
                            Dwarf_Die die,
                            ResinFoundDieFunc func,
                            gpointer user_data)
{
  gboolean carry_on;
  ResinDieDetails details;
  Dwarf_Die child, cur, sibling;

  details.die = die;
  if (dwarf_tag (die, &details.tag, NULL) != DW_DLV_OK)
    return TRUE;

  details.dbg = dbg;

  carry_on = func (&details, user_data);
  if (!carry_on)
    return FALSE;

  if (dwarf_child (die, &child, NULL) != DW_DLV_OK)
    return TRUE;

  carry_on = resin_enumerate_dies_recurse (dbg, child, func, user_data);
  if (!carry_on)
  {
    dwarf_dealloc (dbg, child, DW_DLA_DIE);
    return FALSE;
  }

  cur = child;

  while (TRUE)
  {
    int status;

    status = dwarf_siblingof_b (dbg, cur, TRUE, &sibling, NULL);
    dwarf_dealloc (dbg, cur, DW_DLA_DIE);
    if (status != DW_DLV_OK)
      break;
    cur = sibling;

    carry_on = resin_enumerate_dies_recurse (dbg, cur, func, user_data);
    if (!carry_on)
    {
      dwarf_dealloc (dbg, cur, DW_DLA_DIE);
      break;
    }
  }

  return carry_on;
}

static gboolean
resin_read_die_name (Dwarf_Debug dbg,
                   Dwarf_Die die,
                   gchar ** name)
{
  char * str;

  if (dwarf_diename (die, &str, NULL) != DW_DLV_OK)
    return FALSE;

  *name = g_strdup (str);

  dwarf_dealloc (dbg, str, DW_DLA_STRING);

  return TRUE;
}

static gboolean
resin_read_attribute_location (Dwarf_Debug dbg,
                             Dwarf_Die die,
                             Dwarf_Half id,
                             Dwarf_Addr * address)
{
  gboolean success;
  Dwarf_Attribute attribute;
  Dwarf_Loc_Head_c locations;
  Dwarf_Unsigned count;
  Dwarf_Small lle_value;
  Dwarf_Unsigned raw_low_pc, raw_high_pc;
  Dwarf_Bool debug_addr_unavailable;
  Dwarf_Addr low_pc, high_pc;
  Dwarf_Unsigned loclist_count;
  Dwarf_Locdesc_c loclist;
  Dwarf_Small loclist_source;
  Dwarf_Unsigned expression_offset;
  Dwarf_Unsigned locdesc_offset;
  Dwarf_Small atom;
  Dwarf_Unsigned op1, op2, op3;
  Dwarf_Unsigned offset_for_branch;

  success = FALSE;

  if (dwarf_attr (die, id, &attribute, NULL) != DW_DLV_OK)
    goto invalid_attribute;

  if (dwarf_get_loclist_c (attribute, &locations, &count, NULL) != DW_DLV_OK)
    goto invalid_type;

  if (count != 1)
    goto invalid_locations;

  if (dwarf_get_locdesc_entry_d (locations,
      0,
      &lle_value,
      &raw_low_pc,
      &raw_high_pc,
      &debug_addr_unavailable,
      &low_pc,
      &high_pc,
      &loclist_count,
      &loclist,
      &loclist_source,
      &expression_offset,
      &locdesc_offset,
      NULL) != DW_DLV_OK)
  {
    goto invalid_locations;
  }

  if (lle_value != DW_LLE_offset_pair)
    goto invalid_locations;
  if (loclist_count != 1)
    goto invalid_locations;

  if (dwarf_get_location_op_value_c (loclist,
      0,
      &atom,
      &op1,
      &op2,
      &op3,
      &offset_for_branch,
      NULL) != DW_DLV_OK)
  {
    goto invalid_locations;
  }

  if (atom != DW_OP_addr)
    goto invalid_locations;

  *address = op1;

  success = TRUE;

invalid_locations:
  dwarf_dealloc_loc_head_c (locations);

invalid_type:
  dwarf_dealloc (dbg, attribute, DW_DLA_ATTR);

invalid_attribute:
  return success;
}

static gboolean
resin_read_attribute_address (Dwarf_Debug dbg,
                            Dwarf_Die die,
                            Dwarf_Half id,
                            Dwarf_Addr * address)
{
  gboolean success;
  Dwarf_Attribute attribute;

  if (dwarf_attr (die, id, &attribute, NULL) != DW_DLV_OK)
    return FALSE;

  success = dwarf_formaddr (attribute, address, NULL) == DW_DLV_OK;

  dwarf_dealloc (dbg, attribute, DW_DLA_ATTR);

  return success;
}

static gboolean
resin_read_attribute_uint (Dwarf_Debug dbg,
                         Dwarf_Die die,
                         Dwarf_Half id,
                         Dwarf_Unsigned * value)
{
  gboolean success;
  Dwarf_Attribute attribute;

  if (dwarf_attr (die, id, &attribute, NULL) != DW_DLV_OK)
    return FALSE;

  success = dwarf_formudata (attribute, value, NULL) == DW_DLV_OK;

  dwarf_dealloc (dbg, attribute, DW_DLA_ATTR);

  return success;
}

static gint
resin_compare_pointers (gconstpointer a,
                      gconstpointer b)
{
  return *((gconstpointer *) a) - *((gconstpointer *) b);
}
