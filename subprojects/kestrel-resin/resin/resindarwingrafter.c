/*
 * Copyright (C) 2021-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2021-2023 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resindarwingrafter.h"

#include "resindarwingrafter-priv.h"
#include "resinleb.h"
#include "resinmachomodule-priv.h"
#include "arch-arm64/resinarm64relocator.h"

#include <glib/gprintf.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#define RESIN_BIND_STATE_RESET_SIZE 2
#define RESIN_MAX_LDR_OFFSET (262143 * 4)
#define RESIN_GRAFTED_HOOK_TRAMPOLINE_PREFIX_SIZE \
    G_STRUCT_OFFSET (ResinGraftedHookTrampoline, on_invoke)

typedef struct _ResinGraftedLayout ResinGraftedLayout;
typedef struct _ResinSegmentPairDescriptor ResinSegmentPairDescriptor;
typedef struct _ResinGraftedHookTrampoline ResinGraftedHookTrampoline;
typedef struct _ResinGraftedImportTrampoline ResinGraftedImportTrampoline;
typedef struct _ResinGraftedRuntime ResinGraftedRuntime;
typedef struct _ResinCollectFunctionsOperation ResinCollectFunctionsOperation;
typedef struct _ResinCollectImportsOperation ResinCollectImportsOperation;
typedef struct _ResinImport ResinImport;
typedef struct _ResinBindState ResinBindState;

struct _ResinDarwinGrafter
{
  GObject parent;

  gchar * path;
  ResinDarwinGrafterFlags flags;
  GArray * code_offsets;
};

enum
{
  PROP_0,
  PROP_PATH,
  PROP_FLAGS,
};

struct _ResinGraftedLayout
{
  gsize page_size;

  ResinAddress text_address;
  GArray * segment_pair_descriptors;
  GArray * hook_trampoline_sizes;
  gsize segments_size;

  ResinAddress linkedit_address;
  goffset linkedit_offset_in;
  goffset linkedit_offset_out;
  gsize linkedit_size_in;
  gsize linkedit_size_out;
  gsize linkedit_shift;

  goffset rewritten_binds_offset;
  gsize rewritten_binds_capacity;

  goffset rewritten_binds_split_offset;
  gsize rewritten_binds_shift;
};

struct _ResinSegmentPairDescriptor
{
  ResinAddress code_address;
  goffset code_offset;
  gsize code_size;

  ResinAddress data_address;
  goffset data_offset;
  gsize data_size;

  guint code_offsets_start;
  guint num_code_offsets;

  guint imports_start;
  guint num_imports;
};

#pragma pack (push, 1)

struct _ResinGraftedHookTrampoline
{
  guint32 on_enter[5];
  guint32 on_leave[3];
  guint32 not_active[1];
  guint32 on_invoke[2];
};

struct _ResinGraftedImportTrampoline
{
  guint32 on_enter[3];
  guint32 on_leave[3];
};

struct _ResinGraftedRuntime
{
  guint32 do_begin_invocation[2];
  guint32 do_end_invocation[2];
};

#pragma pack (pop)

struct _ResinCollectFunctionsOperation
{
  GArray * functions;
  gconstpointer linkedit;
};

struct _ResinCollectImportsOperation
{
  GArray * imports;
  ResinAddress text_address;
};

struct _ResinImport
{
  guint32 slot_offset;
  ResinDarwinPageProtection protection;
};

struct _ResinBindState
{
  guint segment_index;
  guint64 offset;
  ResinMachoBindType type;
  ResinMachoBindOrdinal library_ordinal;
  gint64 addend;
  guint16 threaded_table_size;
};

static void resin_darwin_grafter_finalize (GObject * object);
static void resin_darwin_grafter_get_property (GObject * object,
    guint property_id, GValue * value, GParamSpec * pspec);
static void resin_darwin_grafter_set_property (GObject * object,
    guint property_id, const GValue * value, GParamSpec * pspec);
static gboolean resin_darwin_grafter_compute_layout (ResinDarwinGrafter * self,
    ResinMachoModule * module, ResinGraftedLayout * layout, GArray ** code_offsets,
    GArray ** imports, GError ** error);
static void resin_collect_chained_imports (ResinMachoModule * module,
    ResinCollectImportsOperation * op);
static const ResinMachoSegment * resin_find_segment_by_offset (
    ResinMachoModule * module, gsize offset);
static gboolean resin_collect_functions (
    const ResinMachoFunctionStartsDetails * details, gpointer user_data);
static gboolean resin_collect_import (const ResinMachoBindDetails * details,
    gpointer user_data);
static gboolean resin_darwin_grafter_measure_hook (gconstpointer instruction,
    ResinAddress code_address, ResinAddress on_invoke_address, guint * size,
    GError ** error);
static gboolean resin_darwin_grafter_write_on_invoke (ResinArm64Writer * cw,
    gconstpointer instruction, ResinAddress code_address, GError ** error);
static void resin_normalize_code_offsets (GArray * code_offsets);
static int resin_compare_code_offsets (const void * element_a,
    const void * element_b);
static GByteArray * resin_darwin_grafter_transform_load_commands (
    gconstpointer commands_in, guint32 size_of_commands_in,
    guint32 num_commands_in, const ResinGraftedLayout * layout,
    gconstpointer linkedit, guint32 * num_commands_out,
    GByteArray ** merged_binds);
static gboolean resin_darwin_grafter_emit_segments (gpointer output,
    const ResinGraftedLayout * layout, GArray * code_offsets, GArray * imports,
    GError ** error);

static GByteArray * resin_merge_lazy_binds_into_binds (
    const ResinDyldInfoCommand * ic, gconstpointer linkedit);
static void resin_replay_bind_state_transitions (const guint8 * start,
    const guint8 * end, ResinBindState * state);

/**
 * ResinDarwinGrafter:
 *
 * Grafts instrumentation trampolines into a Mach-O binary ahead of time.
 *
 * Where code signing is strictly enforced, executable pages cannot be patched
 * at runtime, so [class@Resin.Interceptor] cannot hook by rewriting code on the
 * fly. The grafter works around this by reserving a trampoline at each chosen
 * code offset and writing the modified binary back to disk; once that binary is
 * loaded, the interceptor claims the matching grafted trampoline instead of
 * patching. This is what the `resin-graft` command-line tool wraps.
 *
 * Choose the offsets to instrument explicitly with
 * [method@Resin.DarwinGrafter.add] and/or have them ingested automatically via
 * [flags@Resin.DarwinGrafterFlags], then call [method@Resin.DarwinGrafter.graft].
 *
 * ```c
 * g_autoptr(GError) error = NULL;
 * ResinDarwinGrafter * grafter = resin_darwin_grafter_new_from_file (
 *     "/path/to/app", RESIN_DARWIN_GRAFTER_FLAGS_INGEST_FUNCTION_STARTS);
 *
 * resin_darwin_grafter_add (grafter, 0x4118);
 *
 * if (!resin_darwin_grafter_graft (grafter, &error))
 *   g_printerr ("Failed to graft: %s\n", error->message);
 *
 * g_object_unref (grafter);
 * ```
 */

/**
 * ResinDarwinGrafterFlags:
 * @RESIN_DARWIN_GRAFTER_FLAGS_NONE: only graft offsets added explicitly
 * @RESIN_DARWIN_GRAFTER_FLAGS_INGEST_FUNCTION_STARTS: also graft every function
 *   listed in `LC_FUNCTION_STARTS`
 * @RESIN_DARWIN_GRAFTER_FLAGS_INGEST_IMPORTS: also graft imported functions
 * @RESIN_DARWIN_GRAFTER_FLAGS_TRANSFORM_LAZY_BINDS: rewrite lazy binds into
 *   regular binds (experimental)
 *
 * Controls which code offsets a [class@Resin.DarwinGrafter] picks up
 * automatically, in addition to those added with
 * [method@Resin.DarwinGrafter.add].
 */

G_DEFINE_TYPE (ResinDarwinGrafter, resin_darwin_grafter, G_TYPE_OBJECT)

static void
resin_darwin_grafter_class_init (ResinDarwinGrafterClass * klass)
{
  GObjectClass * object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = resin_darwin_grafter_finalize;
  object_class->get_property = resin_darwin_grafter_get_property;
  object_class->set_property = resin_darwin_grafter_set_property;

  g_object_class_install_property (object_class, PROP_PATH,
      g_param_spec_string ("path", "Path", "Path", NULL,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
  g_object_class_install_property (object_class, PROP_FLAGS,
      g_param_spec_flags ("flags", "Flags", "Optional flags",
      RESIN_TYPE_DARWIN_GRAFTER_FLAGS, RESIN_DARWIN_GRAFTER_FLAGS_NONE,
      G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS));
}

static void
resin_darwin_grafter_init (ResinDarwinGrafter * self)
{
  self->code_offsets = g_array_new (FALSE, FALSE, sizeof (guint32));
}

static void
resin_darwin_grafter_finalize (GObject * object)
{
  ResinDarwinGrafter * self = RESIN_DARWIN_GRAFTER (object);

  g_array_unref (self->code_offsets);
  g_free (self->path);

  G_OBJECT_CLASS (resin_darwin_grafter_parent_class)->finalize (object);
}

static void
resin_darwin_grafter_get_property (GObject * object,
                                 guint property_id,
                                 GValue * value,
                                 GParamSpec * pspec)
{
  ResinDarwinGrafter * self = RESIN_DARWIN_GRAFTER (object);

  switch (property_id)
  {
    case PROP_PATH:
      g_value_set_string (value, self->path);
      break;
    case PROP_FLAGS:
      g_value_set_flags (value, self->flags);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

static void
resin_darwin_grafter_set_property (GObject * object,
                                 guint property_id,
                                 const GValue * value,
                                 GParamSpec * pspec)
{
  ResinDarwinGrafter * self = RESIN_DARWIN_GRAFTER (object);

  switch (property_id)
  {
    case PROP_PATH:
      g_free (self->path);
      self->path = g_value_dup_string (value);
      break;
    case PROP_FLAGS:
      self->flags = g_value_get_flags (value);
      break;
    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, property_id, pspec);
  }
}

/**
 * resin_darwin_grafter_new_from_file:
 * @path: path to the Mach-O binary to instrument
 * @flags: flags controlling automatic ingestion of code offsets
 *
 * Creates a grafter for the binary at @path.
 *
 * Returns: (transfer full): a new #ResinDarwinGrafter
 */
ResinDarwinGrafter *
resin_darwin_grafter_new_from_file (const gchar * path,
                                  ResinDarwinGrafterFlags flags)
{
  return g_object_new (RESIN_TYPE_DARWIN_GRAFTER,
      "path", path,
      "flags", flags,
      NULL);
}

/**
 * resin_darwin_grafter_add:
 * @self: a #ResinDarwinGrafter
 * @code_offset: file offset of the instruction to reserve a trampoline for
 *
 * Adds @code_offset to the set of locations that will receive a grafted
 * trampoline. The offset is relative to the start of the Mach-O image.
 */
void
resin_darwin_grafter_add (ResinDarwinGrafter * self,
                        guint32 code_offset)
{
  g_array_append_val (self->code_offsets, code_offset);
}

/**
 * resin_darwin_grafter_graft:
 * @self: a #ResinDarwinGrafter
 * @error: return location for a #GError
 *
 * Grafts trampolines for all collected code offsets and writes the modified
 * binary back to its original path. Fails if the binary has already been
 * grafted; if there is nothing to instrument it succeeds without touching the
 * file.
 *
 * Returns: %TRUE on success, %FALSE on failure with @error set
 */
gboolean
resin_darwin_grafter_graft (ResinDarwinGrafter * self,
                          GError ** error)
{
  gboolean success = FALSE;
  ResinMachoModule * module;
  guint i;
  ResinGraftedLayout layout;
  GArray * code_offsets = NULL;
  GArray * imports = NULL;
  gconstpointer input;
  ResinMachHeader64 mach_header;
  gconstpointer commands_in;
  guint32 size_of_commands_in;
  GByteArray * commands_out = NULL;
  GByteArray * merged_binds = NULL;
  GByteArray * output = NULL;
  gconstpointer end_of_load_commands;
  gsize gap_space_used;
  gconstpointer rest_of_gap;
  FILE * file = NULL;

  layout.segment_pair_descriptors = NULL;
  layout.hook_trampoline_sizes = NULL;

  module = resin_macho_module_new_from_file (self->path, RESIN_CPU_ARM64,
      RESIN_PTRAUTH_INVALID, RESIN_MACHO_MODULE_FLAGS_NONE, error);
  if (module == NULL)
    goto beach;

  for (i = 0; i != module->segments->len; i++)
  {
    const ResinMachoSegment * segment =
        &g_array_index (module->segments, ResinMachoSegment, i);

    if (g_str_has_prefix (segment->name, "__KESTREL_"))
      goto already_grafted;
  }

  if (!resin_darwin_grafter_compute_layout (self, module, &layout, &code_offsets,
      &imports, error))
  {
    goto beach;
  }

  if (code_offsets->len + imports->len == 0)
    goto nothing_to_instrument;

  input = module->image->data;

  /* XXX: for now we assume matching endian */
  memcpy (&mach_header, input, sizeof (ResinMachHeader64));

  commands_in = (const ResinMachHeader64 *) input + 1;
  size_of_commands_in = mach_header.sizeofcmds;

  commands_out = resin_darwin_grafter_transform_load_commands (commands_in,
      size_of_commands_in, mach_header.ncmds, &layout, input,
      &mach_header.ncmds, &merged_binds);
  mach_header.sizeofcmds = commands_out->len;

  output = g_byte_array_sized_new (
      layout.linkedit_offset_out + layout.linkedit_size_out);

  g_byte_array_append (output, (const guint8 *) &mach_header,
      sizeof (mach_header));

  g_byte_array_append (output, commands_out->data, commands_out->len);

  end_of_load_commands = (const guint8 *) commands_in + size_of_commands_in;
  /* TODO: shift __TEXT if there's not enough space for our load commands */
  gap_space_used = commands_out->len - size_of_commands_in;
  rest_of_gap = (const guint8 *) end_of_load_commands + gap_space_used;
  g_byte_array_append (output, rest_of_gap, layout.linkedit_offset_in -
      ((const guint8 *) rest_of_gap - (const guint8 *) input));

  g_byte_array_set_size (output, output->len + layout.segments_size);

  if (layout.rewritten_binds_split_offset == -1)
  {
    g_byte_array_append (output,
        (const guint8 *) input + layout.linkedit_offset_in,
        layout.linkedit_size_in);
  }
  else
  {
    gsize head_size =
        layout.rewritten_binds_split_offset - layout.linkedit_offset_in;

    g_byte_array_append (output,
        (const guint8 *) input + layout.linkedit_offset_in,
        head_size);
    g_byte_array_set_size (output, output->len + layout.rewritten_binds_shift);
    g_byte_array_append (output,
        (const guint8 *) input + layout.rewritten_binds_split_offset,
        layout.linkedit_size_in - head_size);
  }

  if (layout.rewritten_binds_offset != -1)
  {
    guint8 * rewritten_binds_start = output->data +
        layout.rewritten_binds_offset + layout.linkedit_shift;
    memcpy (rewritten_binds_start, merged_binds->data, merged_binds->len);
    if (layout.rewritten_binds_capacity > merged_binds->len)
    {
      memset (rewritten_binds_start + merged_binds->len, 0,
          layout.rewritten_binds_capacity - merged_binds->len);
    }
  }

  if (!resin_darwin_grafter_emit_segments (output->data, &layout,
      code_offsets, imports, error))
  {
    goto beach;
  }

  file = fopen (self->path, "wb");
  if (file == NULL)
    goto io_error;

  if (fwrite (output->data, output->len, 1, file) != 1)
    goto io_error;

  success = TRUE;
  goto beach;

already_grafted:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_EXISTS, "Already grafted");
    goto beach;
  }
nothing_to_instrument:
  {
    success = TRUE;
    goto beach;
  }
io_error:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED,
        "%s", g_strerror (errno));
  }
beach:
  {
    g_clear_pointer (&file, fclose);
    g_clear_pointer (&output, g_byte_array_unref);
    g_clear_pointer (&merged_binds, g_byte_array_unref);
    g_clear_pointer (&commands_out, g_byte_array_unref);
    g_clear_pointer (&imports, g_array_unref);
    g_clear_pointer (&code_offsets, g_array_unref);
    g_clear_pointer (&layout.segment_pair_descriptors, g_array_unref);
    g_clear_pointer (&layout.hook_trampoline_sizes, g_array_unref);
    g_clear_object (&module);

    return success;
  }
}

static gboolean
resin_darwin_grafter_compute_layout (ResinDarwinGrafter * self,
                                   ResinMachoModule * module,
                                   ResinGraftedLayout * layout,
                                   GArray ** code_offsets,
                                   GArray ** imports,
                                   GError ** error)
{
  gboolean success = FALSE;
  const guint8 * image_data = module->image->data;
  guint i;
  ResinAddress address_cursor;
  goffset offset_cursor;
  guint pending_imports, pending_code_offsets;

  *code_offsets = NULL;
  *imports = NULL;

  memset (layout, 0, sizeof (ResinGraftedLayout));
  layout->page_size = 16384;
  layout->segments_size = 0;
  layout->linkedit_offset_in = -1;
  for (i = 0; i != module->segments->len; i++)
  {
    const ResinMachoSegment * segment =
        &g_array_index (module->segments, ResinMachoSegment, i);

    if (strcmp (segment->name, "__TEXT") == 0)
    {
      layout->text_address = segment->vm_address;
    }
    else if (strcmp (segment->name, "__LINKEDIT") == 0)
    {
      layout->linkedit_address = segment->vm_address;
      layout->linkedit_offset_in = segment->file_offset;
      layout->linkedit_size_in = segment->file_size;
    }
  }
  if (layout->linkedit_offset_in == -1)
    goto invalid_data;

  layout->linkedit_size_out = layout->linkedit_size_in;
  layout->rewritten_binds_offset = -1;
  layout->rewritten_binds_split_offset = -1;
  if ((self->flags & RESIN_DARWIN_GRAFTER_FLAGS_TRANSFORM_LAZY_BINDS) != 0)
  {
    const ResinMachHeader64 * mach_header;
    gconstpointer command;

    mach_header = (const ResinMachHeader64 *) module->image->data;
    command = mach_header + 1;

    for (i = 0; i != mach_header->ncmds; i++)
    {
      const ResinLoadCommand * lc = command;

      if (lc->cmd == RESIN_LC_DYLD_INFO_ONLY)
      {
        const ResinDyldInfoCommand * ic = command;

        if (ic->lazy_bind_size != 0)
        {
          gboolean lazy_binds_follow_binds;
          gsize addendum;

          lazy_binds_follow_binds =
              ic->lazy_bind_off == ic->bind_off + ic->bind_size;

          layout->rewritten_binds_offset = ic->bind_off;
          layout->rewritten_binds_capacity = RESIN_ALIGN_SIZE (ic->bind_size +
              ic->lazy_bind_size + RESIN_BIND_STATE_RESET_SIZE, 16);

          if (lazy_binds_follow_binds)
          {
            addendum = RESIN_ALIGN_SIZE (layout->rewritten_binds_capacity -
                (ic->bind_size + ic->lazy_bind_size), 16);
            layout->rewritten_binds_capacity =
                ic->bind_size + ic->lazy_bind_size + addendum;
            layout->rewritten_binds_split_offset =
                layout->rewritten_binds_offset + ic->bind_size +
                ic->lazy_bind_size;
          }
          else
          {
            addendum = RESIN_ALIGN_SIZE (
                layout->rewritten_binds_capacity - ic->bind_size, 16);
            layout->rewritten_binds_capacity = ic->bind_size + addendum;
            layout->rewritten_binds_split_offset =
                layout->rewritten_binds_offset + ic->bind_size;
          }

          layout->rewritten_binds_shift = addendum;
          layout->linkedit_size_out += addendum;
        }
      }

      command = (const guint8 *) command + lc->cmdsize;
    }
  }

  *code_offsets = g_array_copy (self->code_offsets);
  if ((self->flags & RESIN_DARWIN_GRAFTER_FLAGS_INGEST_FUNCTION_STARTS) != 0)
  {
    ResinCollectFunctionsOperation op;
    op.functions = *code_offsets;
    op.linkedit = module->image->data;

    resin_macho_module_enumerate_function_starts (module, resin_collect_functions,
        &op);
  }
  resin_normalize_code_offsets (*code_offsets);

  *imports = g_array_new (FALSE, FALSE, sizeof (ResinImport));
  if ((self->flags & RESIN_DARWIN_GRAFTER_FLAGS_INGEST_IMPORTS) != 0)
  {
    ResinCollectImportsOperation op;
    op.imports = *imports;
    op.text_address = layout->text_address;

    resin_collect_chained_imports (module, &op);
    resin_macho_module_enumerate_binds (module, resin_collect_import, &op);
    resin_macho_module_enumerate_lazy_binds (module, resin_collect_import, &op);
  }

  layout->segment_pair_descriptors = g_array_new (FALSE, FALSE,
      sizeof (ResinSegmentPairDescriptor));
  layout->hook_trampoline_sizes = g_array_new (FALSE, FALSE, sizeof (guint));

  pending_imports = (*imports)->len;
  pending_code_offsets = (*code_offsets)->len;

  address_cursor = layout->linkedit_address;
  offset_cursor = layout->linkedit_offset_in;

  while (pending_imports > 0 || pending_code_offsets > 0)
  {
    ResinSegmentPairDescriptor descriptor;
    gsize code_size, hooks_size = 0;
    guint used_imports = 0, used_code_offsets = 0;
    const gsize max_code_size = RESIN_MAX_LDR_OFFSET -
        sizeof (ResinGraftedHeader) -
        sizeof (ResinGraftedImport);

    descriptor.code_address = address_cursor;
    descriptor.code_offset = offset_cursor;
    descriptor.imports_start = (*imports)->len - pending_imports;
    descriptor.code_offsets_start = (*code_offsets)->len - pending_code_offsets;

    while (used_code_offsets != pending_code_offsets)
    {
      guint32 code_offset = g_array_index (*code_offsets, guint32,
          descriptor.code_offsets_start + used_code_offsets);
      ResinAddress on_invoke_address = address_cursor + hooks_size +
          RESIN_GRAFTED_HOOK_TRAMPOLINE_PREFIX_SIZE;
      guint tramp_size;

      if (!resin_darwin_grafter_measure_hook (image_data + code_offset,
          layout->text_address + code_offset, on_invoke_address, &tramp_size,
          error))
      {
        goto beach;
      }

      if (RESIN_ALIGN_SIZE (hooks_size + tramp_size + sizeof (ResinGraftedRuntime),
          layout->page_size) >= max_code_size)
      {
        break;
      }

      g_array_append_val (layout->hook_trampoline_sizes, tramp_size);
      hooks_size += tramp_size;
      used_code_offsets++;
    }

    if (used_code_offsets == pending_code_offsets)
    {
      while (used_imports != pending_imports && RESIN_ALIGN_SIZE (
          hooks_size +
          (used_imports + 1) * sizeof (ResinGraftedImportTrampoline) +
          sizeof (ResinGraftedRuntime),
          layout->page_size) < max_code_size)
      {
        used_imports++;
      }
    }

    code_size = RESIN_ALIGN_SIZE (
        hooks_size +
        used_imports * sizeof (ResinGraftedImportTrampoline) +
        sizeof (ResinGraftedRuntime),
        layout->page_size);

    descriptor.code_size = code_size;
    descriptor.num_code_offsets = used_code_offsets;
    descriptor.num_imports = used_imports;

    pending_imports -= descriptor.num_imports;
    pending_code_offsets -= descriptor.num_code_offsets;

    address_cursor += descriptor.code_size;
    offset_cursor += descriptor.code_size;

    descriptor.data_address = address_cursor;
    descriptor.data_offset = offset_cursor;
    descriptor.data_size = RESIN_ALIGN_SIZE (
        sizeof (ResinGraftedHeader) +
        descriptor.num_code_offsets * sizeof (ResinGraftedHook) +
        descriptor.num_imports * sizeof (ResinGraftedImport),
        layout->page_size);

    g_array_append_val (layout->segment_pair_descriptors, descriptor);

    layout->segments_size += descriptor.data_size + descriptor.code_size;

    address_cursor += descriptor.data_size;
    offset_cursor += descriptor.data_size;
  }

  layout->linkedit_offset_out = offset_cursor;
  layout->linkedit_shift =
      layout->linkedit_offset_out - layout->linkedit_offset_in;

  success = TRUE;
  goto beach;

invalid_data:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_INVALID_ARGUMENT,
        "Invalid Mach-O image");
    goto beach;
  }
beach:
  {
    if (!success)
    {
      g_clear_pointer (imports, g_array_unref);
      g_clear_pointer (code_offsets, g_array_unref);
    }

    return success;
  }
}

static gboolean
resin_darwin_grafter_measure_hook (gconstpointer instruction,
                                 ResinAddress code_address,
                                 ResinAddress on_invoke_address,
                                 guint * size,
                                 GError ** error)
{
  gboolean success;
  guint8 buffer[128];
  ResinArm64Writer cw;

  resin_arm64_writer_init (&cw, buffer);
  cw.pc = on_invoke_address;

  success = resin_darwin_grafter_write_on_invoke (&cw, instruction, code_address,
      error);
  if (success)
  {
    resin_arm64_writer_flush (&cw);
    *size = RESIN_GRAFTED_HOOK_TRAMPOLINE_PREFIX_SIZE +
        resin_arm64_writer_offset (&cw);
  }

  resin_arm64_writer_clear (&cw);

  return success;
}

static gboolean
resin_darwin_grafter_write_on_invoke (ResinArm64Writer * cw,
                                    gconstpointer instruction,
                                    ResinAddress code_address,
                                    GError ** error)
{
  gboolean success = FALSE;
  ResinArm64Relocator rl;
  guint reloc_bytes;

  resin_arm64_relocator_init (&rl, instruction, cw);
  rl.input_pc = code_address;

  reloc_bytes = resin_arm64_relocator_read_one (&rl, NULL);
  if (reloc_bytes == 0)
    goto invalid_instruction;

  resin_arm64_relocator_write_all (&rl);

  if (!resin_arm64_relocator_eoi (&rl) &&
      !resin_arm64_writer_put_b_imm (cw, code_address + reloc_bytes))
  {
    goto target_too_far;
  }

  success = TRUE;
  goto beach;

invalid_instruction:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
        "Unable to graft undecodable instruction");
    goto beach;
  }
target_too_far:
  {
    g_set_error (error, RESIN_ERROR, RESIN_ERROR_NOT_SUPPORTED,
        "Unable to graft instruction too far away from its trampoline");
    goto beach;
  }
beach:
  resin_arm64_relocator_clear (&rl);

  return success;
}

static void
resin_collect_chained_imports (ResinMachoModule * module,
                             ResinCollectImportsOperation * op)
{
  const ResinMachoSegment * linkedit_segment, * segment;
  gsize i;
  ResinMachoModuleImage * image;
  const ResinMachHeader64 * mach_header;
  gconstpointer command;
  gsize command_index;

  if (!resin_macho_module_ensure_image_loaded (module, NULL))
    return;

  linkedit_segment = NULL;
  i = 0;
  while ((segment = resin_macho_module_get_nth_segment (module, i++)) != NULL)
  {
    if (strcmp (segment->name, "__LINKEDIT") == 0)
    {
      linkedit_segment = segment;
      break;
    }
  }
  if (linkedit_segment == NULL)
    return;

  image = module->image;
  mach_header = image->data;

  command = mach_header + 1;
  for (command_index = 0; command_index != mach_header->ncmds; command_index++)
  {
    const ResinLoadCommand * lc = command;

    if (lc->cmd == RESIN_LC_DYLD_CHAINED_FIXUPS)
    {
      const ResinLinkeditDataCommand * fixups = command;
      const ResinChainedFixupsHeader * fixups_header;
      const ResinChainedStartsInImage * image_starts;
      guint seg_index;

      fixups_header = (const ResinChainedFixupsHeader *)
          ((const guint8 *) image->linkedit + fixups->dataoff);

      image_starts = (const ResinChainedStartsInImage *)
          ((const guint8 *) fixups_header + fixups_header->starts_offset);

      for (seg_index = 0; seg_index != image_starts->seg_count; seg_index++)
      {
        const guint seg_offset = image_starts->seg_info_offset[seg_index];
        const ResinChainedStartsInSegment * seg_starts;
        ResinChainedPtrFormat format;
        guint16 page_index;

        if (seg_offset == 0)
          continue;

        seg_starts = (const ResinChainedStartsInSegment *)
            ((const guint8 *) image_starts + seg_offset);
        format = seg_starts->pointer_format;

        segment = resin_find_segment_by_offset (module,
            seg_starts->segment_offset);
        if (segment == NULL)
          continue;

        for (page_index = 0; page_index != seg_starts->page_count; page_index++)
        {
          guint16 start;
          const guint8 * cursor;

          start = seg_starts->page_start[page_index];
          if (start == RESIN_CHAINED_PTR_START_NONE)
            continue;

          cursor = (const guint8 *) mach_header + seg_starts->segment_offset +
              (page_index * seg_starts->page_size) +
              start;

          if (format == RESIN_CHAINED_PTR_64 ||
              format == RESIN_CHAINED_PTR_64_OFFSET)
          {
            const gsize stride = 4;

            while (TRUE)
            {
              const guint64 * slot = (const guint64 *) cursor;
              gsize delta;

              if ((*slot >> 63) == 0)
              {
                ResinChainedPtr64Rebase * item = (ResinChainedPtr64Rebase *) cursor;

                delta = item->next;
              }
              else
              {
                ResinChainedPtr64Bind * item = (ResinChainedPtr64Bind *) cursor;
                ResinImport import;

                delta = item->next;

                import.slot_offset = (const guint8 *) slot -
                    (const guint8 *) mach_header;
                import.protection = segment->protection;

                g_array_append_val (op->imports, import);
              }

              if (delta == 0)
                break;

              cursor += delta * stride;
            }
          }
          else
          {
            const gsize stride = 8;

            while (TRUE)
            {
              const guint64 * slot = (const guint64 *) cursor;
              gsize delta;

              switch (*slot >> 62)
              {
                case 0b00:
                {
                  ResinChainedPtrArm64eRebase * item =
                      (ResinChainedPtrArm64eRebase *) cursor;

                  delta = item->next;

                  break;
                }
                case 0b01:
                {
                  ResinChainedPtrArm64eBind * item =
                      (ResinChainedPtrArm64eBind *) cursor;
                  ResinImport import;

                  delta = item->next;

                  import.slot_offset = (const guint8 *) slot -
                      (const guint8 *) mach_header;
                  import.protection = segment->protection;

                  g_array_append_val (op->imports, import);

                  break;
                }
                case 0b10:
                {
                  ResinChainedPtrArm64eAuthRebase * item =
                      (ResinChainedPtrArm64eAuthRebase *) cursor;

                  delta = item->next;

                  break;
                }
                case 0b11:
                {
                  ResinChainedPtrArm64eAuthBind * item =
                      (ResinChainedPtrArm64eAuthBind *) cursor;
                  ResinImport import;

                  delta = item->next;

                  import.slot_offset = (const guint8 *) slot -
                      (const guint8 *) mach_header;
                  import.protection = segment->protection;

                  g_array_append_val (op->imports, import);

                  break;
                }
              }

              if (delta == 0)
                break;

              cursor += delta * stride;
            }
          }
        }
      }
    }

    command = (const guint8 *) command + lc->cmdsize;
  }
}

static const ResinMachoSegment *
resin_find_segment_by_offset (ResinMachoModule * module,
                            gsize offset)
{
  const ResinMachoSegment * segment;
  gsize i = 0;

  while ((segment = resin_macho_module_get_nth_segment (module, i++)) != NULL)
  {
    if (offset >= segment->file_offset &&
        offset < segment->file_offset + segment->file_size)
    {
      return segment;
    }
  }

  return NULL;
}

static gboolean
resin_collect_functions (const ResinMachoFunctionStartsDetails * details,
                       gpointer user_data)
{
  ResinCollectFunctionsOperation * op = user_data;
  const guint8 * p, * end;
  guint32 offset;

  p = (const guint8 *) op->linkedit + details->file_offset;
  end = p + details->size;

  offset = 0;
  while (p != end)
  {
    guint64 delta;

    delta = resin_read_uleb128 (&p, end);
    if (delta == 0)
      break;

    offset += delta;

    g_array_append_val (op->functions, offset);
  }

  return TRUE;
}

static gboolean
resin_collect_import (const ResinMachoBindDetails * details,
                    gpointer user_data)
{
  ResinCollectImportsOperation * op = user_data;
  const ResinMachoSegment * segment = details->segment;
  ResinImport import;

  import.slot_offset = segment->vm_address - op->text_address + details->offset;
  import.protection = segment->protection;

  g_array_append_val (op->imports, import);

  return TRUE;
}

static void
resin_normalize_code_offsets (GArray * code_offsets)
{
  GHashTable * seen_offsets;
  gint i;

  seen_offsets = g_hash_table_new (NULL, NULL);

  for (i = 0; i < code_offsets->len; i++)
  {
    guint32 offset = g_array_index (code_offsets, guint32, i);

    if (g_hash_table_contains (seen_offsets, GSIZE_TO_POINTER (offset)))
    {
      g_array_remove_index_fast (code_offsets, i);
      i--;
    }
    else
    {
      g_hash_table_add (seen_offsets, GSIZE_TO_POINTER (offset));
    }
  }

  g_hash_table_unref (seen_offsets);

  g_array_sort (code_offsets, resin_compare_code_offsets);
}

static int
resin_compare_code_offsets (const void * element_a,
                          const void * element_b)
{
  const guint32 * a = element_a;
  const guint32 * b = element_b;

  return (gssize) *a - (gssize) *b;
}

static GByteArray *
resin_darwin_grafter_transform_load_commands (gconstpointer commands_in,
                                            guint32 size_of_commands_in,
                                            guint32 num_commands_in,
                                            const ResinGraftedLayout * layout,
                                            gconstpointer linkedit,
                                            guint32 * num_commands_out,
                                            GByteArray ** merged_binds)
{
  GByteArray * commands_out;
  guint32 n;
  gconstpointer command_in;
  guint32 i;

  *merged_binds = NULL;

  commands_out = g_byte_array_sized_new (size_of_commands_in);
  n = 0;

  command_in = commands_in;
  for (i = 0; i != num_commands_in; i++)
  {
    const ResinLoadCommand * lc = command_in;
    gboolean is_linkedit_command = FALSE;
    guint start_offset;
    gpointer command_out;

    if (lc->cmd == RESIN_LC_SEGMENT_64)
    {
      const ResinSegmentCommand64 * sc = command_in;

      is_linkedit_command = sc->fileoff == layout->linkedit_offset_in;
    }

    if (is_linkedit_command)
    {
      guint j;

      for (j = 0; j != layout->segment_pair_descriptors->len; j++)
      {
        const ResinSegmentPairDescriptor * descriptor;
        ResinSegmentCommand64 seg;
        ResinSection64 sect;

        descriptor = &g_array_index (layout->segment_pair_descriptors,
            ResinSegmentPairDescriptor, j);

        seg.cmd = RESIN_LC_SEGMENT_64;
        seg.cmdsize = sizeof (seg) + sizeof (sect);
        g_snprintf (seg.segname, sizeof (seg.segname), "__KESTREL_TEXT%u", j);
        seg.vmaddr = descriptor->code_address;
        seg.vmsize = descriptor->code_size;
        seg.fileoff = descriptor->code_offset;
        seg.filesize = descriptor->code_size;
        seg.maxprot = RESIN_VM_PROT_READ | RESIN_VM_PROT_EXECUTE;
        seg.initprot = RESIN_VM_PROT_READ | RESIN_VM_PROT_EXECUTE;
        seg.nsects = 1;
        seg.flags = 0;
        g_byte_array_append (commands_out,
            (const guint8 *) &seg, sizeof (seg));

        strcpy (sect.sectname, "__trampolines");
        strcpy (sect.segname, seg.segname);
        sect.addr = seg.vmaddr;
        sect.size = seg.vmsize;
        sect.offset = seg.fileoff;
        sect.align = 2;
        sect.reloff = 0;
        sect.nreloc = 0;
        sect.flags = RESIN_S_ATTR_PURE_INSTRUCTIONS |
            RESIN_S_ATTR_SOME_INSTRUCTIONS;
        sect.reserved1 = 0;
        sect.reserved2 = 0;
        sect.reserved3 = 0;
        g_byte_array_append (commands_out,
            (const guint8 *) &sect, sizeof (sect));

        seg.cmd = RESIN_LC_SEGMENT_64;
        seg.cmdsize = sizeof (seg) + sizeof (sect);
        g_snprintf (seg.segname, sizeof (seg.segname), "__KESTREL_DATA%u", j);
        seg.vmaddr = descriptor->data_address;
        seg.vmsize = descriptor->data_size;
        seg.fileoff = descriptor->data_offset;
        seg.filesize = descriptor->data_size;
        seg.maxprot = RESIN_VM_PROT_READ | RESIN_VM_PROT_WRITE;
        seg.initprot = RESIN_VM_PROT_READ | RESIN_VM_PROT_WRITE;
        seg.nsects = 1;
        seg.flags = 0;
        g_byte_array_append (commands_out,
            (const guint8 *) &seg, sizeof (seg));

        strcpy (sect.sectname, "__entries");
        strcpy (sect.segname, seg.segname);
        sect.addr = seg.vmaddr;
        sect.size = seg.vmsize;
        sect.offset = seg.fileoff;
        sect.align = 3;
        sect.reloff = 0;
        sect.nreloc = 0;
        sect.flags = 0;
        sect.reserved1 = 0;
        sect.reserved2 = 0;
        sect.reserved3 = 0;
        g_byte_array_append (commands_out,
            (const guint8 *) &sect, sizeof (sect));

        n += 2;
      }
    }

    start_offset = commands_out->len;
    g_byte_array_append (commands_out, (const guint8 *) lc, lc->cmdsize);
    command_out = commands_out->data + start_offset;
    n++;

#define RESIN_SHIFT(field) \
    if (field >= layout->rewritten_binds_split_offset) \
      field += layout->rewritten_binds_shift; \
    field += layout->linkedit_shift

#define RESIN_MAYBE_SHIFT(field) \
    if (field != 0 && field >= layout->rewritten_binds_split_offset) \
      field += layout->rewritten_binds_shift; \
    if (field != 0) \
      field += layout->linkedit_shift

    switch (lc->cmd)
    {
      case RESIN_LC_SEGMENT_64:
      {
        ResinSegmentCommand64 * sc = command_out;

        if (is_linkedit_command)
        {
          guint64 base = sc->vmaddr - sc->fileoff;

          sc->vmsize =
              RESIN_ALIGN_SIZE (layout->linkedit_size_out, layout->page_size);

          RESIN_SHIFT (sc->fileoff);
          sc->filesize = layout->linkedit_size_out;
          sc->vmaddr = base + sc->fileoff;
        }

        break;
      }
      case RESIN_LC_DYLD_INFO_ONLY:
      {
        ResinDyldInfoCommand * ic = command_out;

        if (layout->rewritten_binds_offset != -1)
        {
          GByteArray * binds;
          gboolean lazy_binds_follow_binds =
              ic->lazy_bind_off == ic->bind_off + ic->bind_size;

          if (!lazy_binds_follow_binds)
          {
            /*
             * Fill the gap left by merging binds and lazy binds, so that
             * __LINKEDIT has no gaps and codesign is happy. We do this by
             * detecting what is preceding the lazy bindings and extending
             * its size.
             */
            if (ic->rebase_off + ic->rebase_size == ic->lazy_bind_off)
              ic->rebase_size += ic->lazy_bind_size;
            else if (ic->weak_bind_off + ic->weak_bind_size ==
                ic->lazy_bind_off)
              ic->weak_bind_size += ic->lazy_bind_size;
            else if (ic->export_off + ic->export_size == ic->lazy_bind_off)
              ic->export_size += ic->lazy_bind_size;
          }

          /*
           * Get rid of lazy binds so Interceptor can index them. This could
           * also be achieved at runtime by calling dlopen() with RTLD_NOW, but
           * we don't know if the library was loaded RTLD_GLOBAL vs RTLD_LOCAL.
           */
          binds = resin_merge_lazy_binds_into_binds (ic, linkedit);
          *merged_binds = binds;
          ic->bind_off =
              layout->rewritten_binds_offset + layout->linkedit_shift;

          /*
           * Adjust the size of binds so that everything is contiguous.
           * Not doing so results in a bug in codesign for which the resulting
           * signed binary turns out corrupted.
           */
          ic->bind_size = layout->rewritten_binds_capacity;

          g_assert (binds->len <= ic->bind_size);

          ic->lazy_bind_off = 0;
          ic->lazy_bind_size = 0;
        }
        else
        {
          RESIN_MAYBE_SHIFT (ic->bind_off);
          RESIN_MAYBE_SHIFT (ic->lazy_bind_off);
        }

        RESIN_MAYBE_SHIFT (ic->rebase_off);
        RESIN_MAYBE_SHIFT (ic->weak_bind_off);
        RESIN_MAYBE_SHIFT (ic->export_off);

        break;
      }
      case RESIN_LC_SYMTAB:
      {
        ResinSymtabCommand * sc = command_out;

        RESIN_SHIFT (sc->symoff);
        RESIN_SHIFT (sc->stroff);

        break;
      }
      case RESIN_LC_DYSYMTAB:
      {
        ResinDysymtabCommand * dc = command_out;

        RESIN_MAYBE_SHIFT (dc->tocoff);
        RESIN_MAYBE_SHIFT (dc->modtaboff);
        RESIN_MAYBE_SHIFT (dc->extrefsymoff);
        RESIN_SHIFT (dc->indirectsymoff); /* XXX: is it always specified? */
        RESIN_MAYBE_SHIFT (dc->extreloff);
        RESIN_MAYBE_SHIFT (dc->locreloff);

        break;
      }
      case RESIN_LC_CODE_SIGNATURE:
      case RESIN_LC_SEGMENT_SPLIT_INFO:
      case RESIN_LC_FUNCTION_STARTS:
      case RESIN_LC_DATA_IN_CODE:
      case RESIN_LC_DYLIB_CODE_SIGN_DRS:
      case RESIN_LC_LINKER_OPTIMIZATION_HINT:
      case RESIN_LC_DYLD_CHAINED_FIXUPS:
      case RESIN_LC_DYLD_EXPORTS_TRIE:
      {
        ResinLinkeditDataCommand * dc = command_out;

        RESIN_SHIFT (dc->dataoff);

        break;
      }
      default:
        break;
    }

    command_in = (const guint8 *) command_in + lc->cmdsize;
  }

  *num_commands_out = n;

  return commands_out;
}

static gboolean
resin_darwin_grafter_emit_segments (gpointer output,
                                  const ResinGraftedLayout * layout,
                                  GArray * code_offsets,
                                  GArray * imports,
                                  GError ** error)
{
  gboolean success = FALSE;
  ResinArm64Writer cw;
  guint i, j;

  resin_arm64_writer_init (&cw, NULL);

  for (j = 0; j != layout->segment_pair_descriptors->len; j++)
  {
    const ResinSegmentPairDescriptor * descriptor;
    gpointer code, data;
    ResinGraftedImportTrampoline * import_trampolines;
    ResinGraftedHeader * header;
    ResinGraftedHook * hook_entries;
    ResinGraftedImport * import_entries;
    ResinAddress hook_trampolines_addr, import_trampolines_addr;
    ResinAddress runtime_addr, do_begin_invocation_addr, do_end_invocation_addr;
    ResinAddress header_addr, begin_invocation_addr, end_invocation_addr;
    ResinAddress hook_entries_addr, import_entries_addr;
    gsize hooks_size, hook_offset;

    descriptor = &g_array_index (layout->segment_pair_descriptors,
        ResinSegmentPairDescriptor, j);

    code = (guint8 *) output + descriptor->code_offset;
    data = (guint8 *) output + descriptor->data_offset;

    memset (code, 0, descriptor->code_size);
    memset (data, 0, descriptor->data_size);

    hooks_size = 0;
    for (i = 0; i != descriptor->num_code_offsets; i++)
    {
      hooks_size += g_array_index (layout->hook_trampoline_sizes, guint,
          descriptor->code_offsets_start + i);
    }

    import_trampolines =
        (ResinGraftedImportTrampoline *) ((guint8 *) code + hooks_size);

    header = data;
    hook_entries = (ResinGraftedHook *) (header + 1);
    import_entries = (ResinGraftedImport *) (hook_entries +
        descriptor->num_code_offsets);

    header->abi_version = RESIN_DARWIN_GRAFTER_ABI_VERSION;
    header->num_hooks = descriptor->num_code_offsets;
    header->num_imports = descriptor->num_imports;

    hook_trampolines_addr = descriptor->code_address;
    import_trampolines_addr = hook_trampolines_addr + hooks_size;

    runtime_addr = import_trampolines_addr +
        descriptor->num_imports * sizeof (ResinGraftedImportTrampoline);
    do_begin_invocation_addr = runtime_addr +
        G_STRUCT_OFFSET (ResinGraftedRuntime, do_begin_invocation);
    do_end_invocation_addr = runtime_addr +
        G_STRUCT_OFFSET (ResinGraftedRuntime, do_end_invocation);

    header_addr = descriptor->data_address;
    begin_invocation_addr = header_addr +
        G_STRUCT_OFFSET (ResinGraftedHeader, begin_invocation);
    end_invocation_addr = header_addr +
        G_STRUCT_OFFSET (ResinGraftedHeader, end_invocation);

    hook_entries_addr = header_addr + sizeof (ResinGraftedHeader);
    import_entries_addr = hook_entries_addr +
        descriptor->num_code_offsets * sizeof (ResinGraftedHook);

    hook_offset = 0;
    for (i = 0; i != descriptor->num_code_offsets; i++)
    {
      guint32 code_offset, * code_instructions, original_insn;
      ResinAddress code_addr;
      guint8 * trampoline = (guint8 *) code + hook_offset;
      guint tramp_size = g_array_index (layout->hook_trampoline_sizes, guint,
          descriptor->code_offsets_start + i);
      ResinAddress trampoline_addr, on_enter_addr;
      ResinGraftedHook * entry = &hook_entries[i];
      ResinAddress entry_addr, flags_addr, user_data_addr;
      gconstpointer not_active = trampoline;

      code_offset = g_array_index (code_offsets, guint32,
          i + descriptor->code_offsets_start);
      code_addr = layout->text_address + code_offset;
      code_instructions = (guint32 *) ((guint8 *) output + code_offset);

      original_insn = code_instructions[0];

      trampoline_addr = hook_trampolines_addr + hook_offset;
      on_enter_addr = trampoline_addr +
          G_STRUCT_OFFSET (ResinGraftedHookTrampoline, on_enter);

      entry_addr = hook_entries_addr + i * sizeof (ResinGraftedHook);
      flags_addr = entry_addr + G_STRUCT_OFFSET (ResinGraftedHook, flags);
      user_data_addr = entry_addr + G_STRUCT_OFFSET (ResinGraftedHook, user_data);

      resin_arm64_writer_reset (&cw, code_instructions);
      cw.pc = code_addr;
      resin_arm64_writer_put_b_imm (&cw, on_enter_addr);
      resin_arm64_writer_flush (&cw);

      resin_arm64_writer_reset (&cw, trampoline);
      cw.pc = on_enter_addr;
      resin_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X16, ARM64_REG_X17);
      resin_arm64_writer_put_ldr_reg_u32_ptr (&cw, ARM64_REG_W16, flags_addr);
      resin_arm64_writer_put_tbz_reg_imm_label (&cw,
          ARM64_REG_W16, 0, not_active);
      if (!resin_arm64_writer_put_ldr_reg_u64_ptr (&cw,
          ARM64_REG_X17, user_data_addr))
      {
        goto ldr_error;
      }
      resin_arm64_writer_put_b_imm (&cw, do_begin_invocation_addr);

      g_assert (cw.pc == trampoline_addr +
          G_STRUCT_OFFSET (ResinGraftedHookTrampoline, on_leave));
      resin_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X16, ARM64_REG_X17);
      if (!resin_arm64_writer_put_ldr_reg_u64_ptr (&cw,
          ARM64_REG_X17, user_data_addr))
      {
        goto ldr_error;
      }
      resin_arm64_writer_put_b_imm (&cw, do_end_invocation_addr);

      g_assert (cw.pc == trampoline_addr +
          G_STRUCT_OFFSET (ResinGraftedHookTrampoline, not_active));
      resin_arm64_writer_put_label (&cw, not_active);
      resin_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X16, ARM64_REG_X17);

      g_assert (cw.pc == trampoline_addr +
          G_STRUCT_OFFSET (ResinGraftedHookTrampoline, on_invoke));
      if (!resin_darwin_grafter_write_on_invoke (&cw, &original_insn, code_addr,
          error))
      {
        goto beach;
      }

      resin_arm64_writer_flush (&cw);
      g_assert (resin_arm64_writer_offset (&cw) == tramp_size);

      entry->code_offset = code_offset;
      entry->trampoline_offset = trampoline_addr - layout->text_address;
      entry->flags =
          tramp_size                                            << 24 |
          G_STRUCT_OFFSET (ResinGraftedHookTrampoline, on_enter)  << 17 |
          G_STRUCT_OFFSET (ResinGraftedHookTrampoline, on_leave)  << 10 |
          G_STRUCT_OFFSET (ResinGraftedHookTrampoline, on_invoke) <<  3 |
          0x0;

      hook_offset += tramp_size;
    }

    for (i = 0; i != descriptor->num_imports; i++)
    {
      const ResinImport * import;
      ResinGraftedImportTrampoline * trampoline = &import_trampolines[i];
      ResinAddress trampoline_addr;
      ResinGraftedImport * entry = &import_entries[i];
      ResinAddress entry_addr, user_data_addr;

      import = &g_array_index (imports, ResinImport,
          i + descriptor->imports_start);

      trampoline_addr =
          import_trampolines_addr + i * sizeof (ResinGraftedImportTrampoline);

      entry_addr = import_entries_addr + i * sizeof (ResinGraftedImport);
      user_data_addr =
          entry_addr + G_STRUCT_OFFSET (ResinGraftedImport, user_data);

      resin_arm64_writer_reset (&cw, trampoline->on_enter);
      cw.pc = trampoline_addr +
          G_STRUCT_OFFSET (ResinGraftedImportTrampoline, on_enter);
      resin_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X16, ARM64_REG_X17);
      if (!resin_arm64_writer_put_ldr_reg_u64_ptr (&cw,
          ARM64_REG_X17, user_data_addr))
      {
        goto ldr_error;
      }
      resin_arm64_writer_put_b_imm (&cw, do_begin_invocation_addr);

      g_assert (cw.pc == trampoline_addr +
          G_STRUCT_OFFSET (ResinGraftedImportTrampoline, on_leave));
      resin_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X16, ARM64_REG_X17);
      if (!resin_arm64_writer_put_ldr_reg_u64_ptr (&cw,
          ARM64_REG_X17, user_data_addr))
      {
        goto ldr_error;
      }
      resin_arm64_writer_put_b_imm (&cw, do_end_invocation_addr);

      resin_arm64_writer_flush (&cw);
      g_assert (
          resin_arm64_writer_offset (&cw) == sizeof (ResinGraftedImportTrampoline));

      entry->slot_offset = import->slot_offset;
      entry->trampoline_offset = trampoline_addr - layout->text_address;
      entry->flags =
          sizeof (ResinGraftedImportTrampoline)                     << 24 |
          G_STRUCT_OFFSET (ResinGraftedImportTrampoline, on_enter)  << 17 |
          G_STRUCT_OFFSET (ResinGraftedImportTrampoline, on_leave)  << 10 |
          0x0;
    }

    resin_arm64_writer_reset (&cw, import_trampolines + descriptor->num_imports);

    cw.pc = do_begin_invocation_addr;
    if (!resin_arm64_writer_put_ldr_reg_u64_ptr (&cw,
        ARM64_REG_X16, begin_invocation_addr))
    {
      goto ldr_error;
    }
    resin_arm64_writer_put_br_reg (&cw, ARM64_REG_X16);

    g_assert (cw.pc == do_end_invocation_addr);
    if (!resin_arm64_writer_put_ldr_reg_u64_ptr (&cw,
        ARM64_REG_X16, end_invocation_addr))
    {
      goto ldr_error;
    }
    resin_arm64_writer_put_br_reg (&cw, ARM64_REG_X16);
  }

  success = TRUE;
  goto beach;

ldr_error:
  g_set_error (error, RESIN_ERROR, RESIN_ERROR_FAILED,
      "LDR target too far away; please file a bug");

beach:
  resin_arm64_writer_clear (&cw);

  return success;
}

static GByteArray *
resin_merge_lazy_binds_into_binds (const ResinDyldInfoCommand * ic,
                                 gconstpointer linkedit)
{
  GByteArray * binds;
  guint8 terminator;

  binds = g_byte_array_sized_new (ic->bind_size + ic->lazy_bind_size);

  g_byte_array_append (binds, (const guint8 *) linkedit + ic->bind_off,
      ic->bind_size);

  while (binds->len > 0 && (binds->data[binds->len - 1] & RESIN_BIND_OPCODE_MASK)
      == RESIN_BIND_OPCODE_DONE)
  {
    g_byte_array_set_size (binds, binds->len - 1);
  }

  if (ic->lazy_bind_size != 0)
  {
    ResinBindState state;
    const guint8 * start, * end, * p;
    const gsize pointer_size = sizeof (guint64);

    resin_replay_bind_state_transitions (binds->data, binds->data + binds->len,
        &state);

    start = (const guint8 *) linkedit + ic->lazy_bind_off;
    end = start + ic->lazy_bind_size;
    p = start;

    if (state.addend != 0)
    {
      guint8 reset_state[RESIN_BIND_STATE_RESET_SIZE] = {
        RESIN_BIND_OPCODE_SET_ADDEND_SLEB,
        0
      };

      /*
       * Prevent some of the previous state from bleeding into the converted
       * lazy bindings, which state must be treated as a different "context".
       */
      g_byte_array_append (binds, reset_state, sizeof (reset_state));

      state.addend = 0;
    }

    while (p != end)
    {
      const guint8 * opcode_start;
      guint8 opcode, immediate;
      gboolean keep;
      ResinMachoBindOrdinal new_library_ordinal;
      gint64 new_addend;
      guint new_segment_index;
      guint64 new_offset;

      opcode_start = p;

      opcode = *p & RESIN_BIND_OPCODE_MASK;
      immediate = *p & RESIN_BIND_IMMEDIATE_MASK;
      p++;

      keep = FALSE;
      switch (opcode)
      {
        case RESIN_BIND_OPCODE_DONE:
          break;
        case RESIN_BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
        case RESIN_BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
        case RESIN_BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
          switch (opcode)
          {
            case RESIN_BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
              new_library_ordinal = immediate;
              break;
            case RESIN_BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
              new_library_ordinal = resin_read_uleb128 (&p, end);
              break;
            case RESIN_BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
              if (immediate == 0)
              {
                new_library_ordinal = 0;
              }
              else
              {
                gint8 value = RESIN_BIND_OPCODE_MASK | immediate;
                new_library_ordinal = value;
              }
              break;
            default:
              g_assert_not_reached ();
          }

          if (new_library_ordinal != state.library_ordinal)
          {
            state.library_ordinal = new_library_ordinal;
            keep = TRUE;
          }

          break;
        case RESIN_BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM:
          while (*p != '\0')
            p++;
          p++;
          keep = TRUE;
          break;
        case RESIN_BIND_OPCODE_SET_TYPE_IMM:
          if (immediate != state.type)
          {
            state.type = immediate;
            keep = TRUE;
          }
          break;
        case RESIN_BIND_OPCODE_SET_ADDEND_SLEB:
          new_addend = resin_read_sleb128 (&p, end);
          if (new_addend != state.addend)
          {
            state.addend = new_addend;
            keep = TRUE;
          }
          break;
        case RESIN_BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
          new_segment_index = immediate;
          new_offset = resin_read_uleb128 (&p, end);
          if (new_segment_index != state.segment_index ||
              new_offset != state.offset)
          {
            state.segment_index = new_segment_index;
            state.offset = new_offset;
            keep = TRUE;
          }
          break;
        case RESIN_BIND_OPCODE_ADD_ADDR_ULEB:
          new_offset = state.offset + resin_read_uleb128 (&p, end);
          if (new_offset != state.offset)
          {
            state.offset = new_offset;
            keep = TRUE;
          }
          break;
        case RESIN_BIND_OPCODE_DO_BIND:
          state.offset += pointer_size;
          keep = TRUE;
          break;
        case RESIN_BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB:
        case RESIN_BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
        case RESIN_BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
        default:
          goto malformed_lazy_bind;
      }

      if (keep)
        g_byte_array_append (binds, opcode_start, p - opcode_start);
    }
  }

malformed_lazy_bind:
  terminator = RESIN_BIND_OPCODE_DONE;
  g_byte_array_append (binds, &terminator, sizeof (terminator));

  return binds;
}

static void
resin_replay_bind_state_transitions (const guint8 * start,
                                   const guint8 * end,
                                   ResinBindState * state)
{
  const gsize pointer_size = sizeof (guint64);
  const guint8 * p;
  gboolean done;

  p = start;
  done = FALSE;

  state->segment_index = 0;
  state->offset = 0;
  state->type = 0;
  state->library_ordinal = 0;
  state->addend = 0;
  state->threaded_table_size = 0;

  while (!done && p != end)
  {
    guint8 opcode = *p & RESIN_BIND_OPCODE_MASK;
    guint8 immediate = *p & RESIN_BIND_IMMEDIATE_MASK;

    p++;

    switch (opcode)
    {
      case RESIN_BIND_OPCODE_DONE:
        done = TRUE;
        break;
      case RESIN_BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
        state->library_ordinal = immediate;
        break;
      case RESIN_BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
        state->library_ordinal = resin_read_uleb128 (&p, end);
        break;
      case RESIN_BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
        if (immediate == 0)
        {
          state->library_ordinal = 0;
        }
        else
        {
          gint8 value = RESIN_BIND_OPCODE_MASK | immediate;
          state->library_ordinal = value;
        }
        break;
      case RESIN_BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM:
        while (*p != '\0')
          p++;
        p++;
        break;
      case RESIN_BIND_OPCODE_SET_TYPE_IMM:
        state->type = immediate;
        break;
      case RESIN_BIND_OPCODE_SET_ADDEND_SLEB:
        state->addend = resin_read_sleb128 (&p, end);
        break;
      case RESIN_BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
        state->segment_index = immediate;
        state->offset = resin_read_uleb128 (&p, end);
        break;
      case RESIN_BIND_OPCODE_ADD_ADDR_ULEB:
        state->offset += resin_read_uleb128 (&p, end);
        break;
      case RESIN_BIND_OPCODE_DO_BIND:
        state->offset += pointer_size;
        break;
      case RESIN_BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB:
        state->offset += pointer_size + resin_read_uleb128 (&p, end);
        break;
      case RESIN_BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
        state->offset += pointer_size + (immediate * pointer_size);
        break;
      case RESIN_BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
      {
        guint64 count, skip;

        count = resin_read_uleb128 (&p, end);
        skip = resin_read_uleb128 (&p, end);
        state->offset += count * (pointer_size + skip);

        break;
      }
      case RESIN_BIND_OPCODE_THREADED:
      {
        switch (immediate)
        {
          case RESIN_BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB:
            state->type = RESIN_MACHO_BIND_THREADED_TABLE;
            state->threaded_table_size = resin_read_uleb128 (&p, end);
            break;
          case RESIN_BIND_SUBOPCODE_THREADED_APPLY:
            state->type = RESIN_MACHO_BIND_THREADED_ITEMS;
            break;
          default:
            return;
        }

        break;
      }
      default:
        return;
    }
  }
}

void
_resin_grafted_hook_activate (ResinGraftedHook * self)
{
  self->flags |= 1;
}

void
_resin_grafted_hook_deactivate (ResinGraftedHook * self)
{
  self->flags &= ~1;
}
