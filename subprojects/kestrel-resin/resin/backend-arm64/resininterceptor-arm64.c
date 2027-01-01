/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2022-2025 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2026 inforcqb <fanjiawei080615@qq.com>
 * Copyright (C) 2026 Jiska Classen <jclassen@seemoo.tu-darmstadt.de>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resininterceptor-priv.h"

#include "resinarm64reader.h"
#include "resinarm64relocator.h"
#include "resinarm64writer.h"
#include "resincloak.h"
#include "resinlibc.h"
#include "resinmemory.h"
#ifdef HAVE_DARWIN
# include "resin/resindarwin.h"
# include "resindarwingrafter-priv.h"
#endif

#ifdef HAVE_DARWIN
# include <dlfcn.h>
# include <mach-o/dyld.h>
# include <mach-o/loader.h>
# include <stdlib.h>
#endif

#define RESIN_INTERCEPTOR_FULL_REDIRECT_SIZE 16

#define RESIN_ARM64_LOGICAL_PAGE_SIZE 4096

#define RESIN_BTI_C 0xd503245f
#define RESIN_STP_X16_X30_SP_PRE_DEC_16 0xa9bf7bf0

#define RESIN_FRAME_OFFSET_CPU_CONTEXT 0
#define RESIN_FRAME_OFFSET_NEXT_HOP \
    (RESIN_FRAME_OFFSET_CPU_CONTEXT + sizeof (ResinCpuContext))

#define RESIN_FCDATA(context) \
    ((ResinArm64FunctionContextData *) (context)->backend_data.storage)

typedef struct _ResinArm64FunctionContextData ResinArm64FunctionContextData;
typedef struct _ResinThunkSet ResinThunkSet;
typedef struct _ResinEmitThunksContext ResinEmitThunksContext;

struct _ResinInterceptorBackend
{
  GRecMutex * mutex;
  ResinCodeAllocator * allocator;

  ResinArm64Writer writer;
  ResinArm64Relocator relocator;

  GHashTable * thunks_by_scratch_reg;
};

struct _ResinThunkSet
{
  gpointer page;
  gpointer enter_thunk;
  gpointer leave_thunk;
};

struct _ResinEmitThunksContext
{
  ResinInterceptorBackend * backend;
  ResinThunkSet * thunks;
  arm64_reg scratch_reg;
};

struct _ResinArm64FunctionContextData
{
  guint redirect_code_size;
  guint min_reloc_bytes;
  arm64_reg scratch_reg;
  guint available_space;
};

G_STATIC_ASSERT (sizeof (ResinArm64FunctionContextData)
    <= sizeof (ResinFunctionContextBackendData));

static gboolean resin_find_code_range (gconstpointer address,
    ResinMemoryRange * range);
static gboolean resin_interceptor_backend_write_custom_redirect (
    ResinInterceptorBackend * self, ResinFunctionContext * ctx, gpointer target);

static gboolean resin_is_plt_header (gconstpointer address);

static ResinThunkSet * resin_interceptor_backend_get_thunks (
    ResinInterceptorBackend * self, arm64_reg scratch_reg);
static ResinThunkSet * resin_thunk_set_new (ResinInterceptorBackend * backend,
    arm64_reg scratch_reg);
static void resin_thunk_set_free (ResinThunkSet * thunks);

static void resin_emit_thunks (gpointer mem, ResinEmitThunksContext * ctx);
static void resin_emit_enter_thunk (ResinArm64Writer * aw, arm64_reg scratch_reg);
static void resin_emit_leave_thunk (ResinArm64Writer * aw, arm64_reg scratch_reg);

static void resin_emit_prolog (ResinArm64Writer * aw);
static void resin_emit_load_function_context (ResinArm64Writer * aw,
    arm64_reg scratch_reg);
static void resin_emit_epilog (ResinArm64Writer * aw, arm64_reg scratch_reg);

ResinInterceptorBackend *
_resin_interceptor_backend_create (GRecMutex * mutex,
                                 ResinCodeAllocator * allocator)
{
  ResinInterceptorBackend * backend;

  backend = g_slice_new0 (ResinInterceptorBackend);
  backend->mutex = mutex;
  backend->allocator = allocator;

  if (resin_process_get_code_signing_policy () == RESIN_CODE_SIGNING_OPTIONAL)
  {
    resin_arm64_writer_init (&backend->writer, NULL);
    resin_arm64_relocator_init (&backend->relocator, NULL, &backend->writer);

    backend->thunks_by_scratch_reg = g_hash_table_new_full (NULL, NULL, NULL,
        (GDestroyNotify) resin_thunk_set_free);
  }

  return backend;
}

void
_resin_interceptor_backend_destroy (ResinInterceptorBackend * backend)
{
  if (backend->thunks_by_scratch_reg != NULL)
  {
    g_hash_table_unref (backend->thunks_by_scratch_reg);

    resin_arm64_relocator_clear (&backend->relocator);
    resin_arm64_writer_clear (&backend->writer);
  }

  g_slice_free (ResinInterceptorBackend, backend);
}

#ifdef HAVE_DARWIN

typedef struct _ResinImportTarget ResinImportTarget;
typedef struct _ResinImportEntry ResinImportEntry;
typedef struct _ResinClaimHookOperation ResinClaimHookOperation;
typedef struct _ResinGraftedSegmentPairDetails ResinGraftedSegmentPairDetails;

typedef gboolean (* ResinFoundGraftedSegmentPairFunc) (
    const ResinGraftedSegmentPairDetails * details, gpointer user_data);

struct _ResinImportTarget
{
  gpointer implementation;
  ResinFunctionContext * ctx;
  GArray * entries;
};

struct _ResinImportEntry
{
  const struct mach_header_64 * mach_header;
  ResinGraftedImport * import;
};

struct _ResinClaimHookOperation
{
  ResinFunctionContext * ctx;
  guint32 code_offset;

  gboolean success;
};

struct _ResinGraftedSegmentPairDetails
{
  const struct mach_header_64 * mach_header;

  ResinGraftedHeader * header;

  ResinGraftedHook * hooks;
  guint32 num_hooks;

  ResinGraftedImport * imports;
  guint32 num_imports;
};

extern void _resin_interceptor_begin_invocation (void);
extern void _resin_interceptor_end_invocation (void);

static void resin_on_module_added (const struct mach_header * mh,
    intptr_t vmaddr_slide);
static void resin_on_module_removed (const struct mach_header * mh,
    intptr_t vmaddr_slide);
static gboolean resin_attach_segment_pair (
    const ResinGraftedSegmentPairDetails * details, gpointer user_data);
static gboolean resin_detach_segment_pair (
    const ResinGraftedSegmentPairDetails * details, gpointer user_data);
static gboolean resin_claim_hook_if_found_in_pair (
    const ResinGraftedSegmentPairDetails * details, gpointer user_data);

static ResinImportTarget * resin_import_target_register (gpointer implementation);
static void resin_import_target_link (ResinImportTarget * self,
    ResinFunctionContext * ctx);
static void resin_import_target_free (ResinImportTarget * target);
static void resin_import_target_maybe_activate (ResinImportTarget * self,
    const ResinImportEntry * entry);
static void resin_import_target_activate (ResinImportTarget * self,
    const ResinImportEntry * entry);
static void resin_import_target_deactivate (ResinImportTarget * self,
    const ResinImportEntry * entry);

static void resin_enumerate_grafted_segment_pairs (gconstpointer mach_header,
    ResinFoundGraftedSegmentPairFunc func, gpointer user_data);

static int resin_compare_grafted_hook (const void * element_a,
    const void * element_b);

static gboolean resin_is_system_module (const gchar * path);

static ResinInterceptorBackend * resin_interceptor_backend = NULL;
static GHashTable * resin_import_targets = NULL;

gboolean
_resin_interceptor_backend_claim_grafted_trampoline (ResinInterceptorBackend * self,
                                                   ResinFunctionContext * ctx)
{
  ResinImportTarget * target;
  Dl_info info;
  ResinClaimHookOperation op;

  if (resin_interceptor_backend == NULL)
  {
    resin_interceptor_backend = self;
    resin_import_targets = g_hash_table_new_full (NULL, NULL, NULL,
        (GDestroyNotify) resin_import_target_free);

    _dyld_register_func_for_add_image (resin_on_module_added);
    _dyld_register_func_for_remove_image (resin_on_module_removed);
  }

  target = g_hash_table_lookup (resin_import_targets, ctx->function_address);
  if (target != NULL)
  {
    resin_import_target_link (target, ctx);
    return TRUE;
  }

  if (dladdr (ctx->function_address, &info) == 0)
    return FALSE;

  op.ctx = ctx;
  op.code_offset = (guint8 *) ctx->function_address - (guint8 *) info.dli_fbase;

  op.success = FALSE;

  resin_enumerate_grafted_segment_pairs (info.dli_fbase,
      resin_claim_hook_if_found_in_pair, &op);

  if (!op.success && resin_is_system_module (info.dli_fname))
  {
    target = resin_import_target_register (ctx->function_address);
    resin_import_target_link (target, ctx);
    return TRUE;
  }

  return op.success;
}

static void
resin_on_module_added (const struct mach_header * mh,
                     intptr_t vmaddr_slide)
{
  g_rec_mutex_lock (resin_interceptor_backend->mutex);
  resin_enumerate_grafted_segment_pairs (mh, resin_attach_segment_pair, NULL);
  g_rec_mutex_unlock (resin_interceptor_backend->mutex);
}

static void
resin_on_module_removed (const struct mach_header * mh,
                       intptr_t vmaddr_slide)
{
  g_rec_mutex_lock (resin_interceptor_backend->mutex);
  resin_enumerate_grafted_segment_pairs (mh, resin_detach_segment_pair, NULL);
  g_rec_mutex_unlock (resin_interceptor_backend->mutex);
}

static gboolean
resin_attach_segment_pair (const ResinGraftedSegmentPairDetails * details,
                         gpointer user_data)
{
  const struct mach_header_64 * mach_header = details->mach_header;
  ResinGraftedHeader * header = details->header;
  ResinGraftedImport * imports = details->imports;
  guint32 i;

  header->begin_invocation =
      GPOINTER_TO_SIZE (_resin_interceptor_begin_invocation);
  header->end_invocation =
      GPOINTER_TO_SIZE (_resin_interceptor_end_invocation);

  for (i = 0; i != header->num_imports; i++)
  {
    ResinGraftedImport * import = &imports[i];
    gpointer * slot, implementation;
    ResinImportTarget * target;
    ResinImportEntry entry;

    slot = (gpointer *) ((const guint8 *) mach_header + import->slot_offset);
    implementation = *slot;

    target = g_hash_table_lookup (resin_import_targets, implementation);
    if (target == NULL)
      target = resin_import_target_register (implementation);

    entry.mach_header = mach_header;
    entry.import = import;
    g_array_append_val (target->entries, entry);

    resin_import_target_maybe_activate (target, &entry);
  }

  return TRUE;
}

static gboolean
resin_detach_segment_pair (const ResinGraftedSegmentPairDetails * details,
                         gpointer user_data)
{
  const struct mach_header_64 * mach_header = details->mach_header;
  GHashTableIter iter;
  gpointer implementation;
  ResinImportTarget * target;
  GQueue empty_targets = G_QUEUE_INIT;
  GList * cur;

  g_hash_table_iter_init (&iter, resin_import_targets);
  while (g_hash_table_iter_next (&iter, &implementation, (gpointer *) &target))
  {
    GArray * entries = target->entries;
    gint i;

    for (i = 0; i < entries->len; i++)
    {
      ResinImportEntry * entry = &g_array_index (entries, ResinImportEntry, i);
      if (entry->mach_header == mach_header)
      {
        g_array_remove_index_fast (entries, i);
        i--;
      }
    }

    if (target->ctx == NULL && entries->len == 0)
    {
      g_queue_push_tail (&empty_targets, implementation);
    }
    else if (entries->len != 0)
    {
      resin_import_target_maybe_activate (target,
          &g_array_index (entries, ResinImportEntry, 0));
    }
  }

  for (cur = empty_targets.head; cur != NULL; cur = cur->next)
  {
    g_hash_table_remove (resin_import_targets, cur->data);
  }

  g_queue_clear (&empty_targets);

  return TRUE;
}

static gboolean
resin_claim_hook_if_found_in_pair (const ResinGraftedSegmentPairDetails * details,
                                 gpointer user_data)
{
  ResinClaimHookOperation * op = user_data;
  ResinFunctionContext * ctx = op->ctx;
  ResinGraftedHook key = { 0, };
  ResinGraftedHook * hook;
  guint8 * trampoline;

  key.code_offset = op->code_offset;
  hook = bsearch (&key, details->hooks, details->header->num_hooks,
      sizeof (ResinGraftedHook), resin_compare_grafted_hook);
  if (hook == NULL)
    return TRUE;

  hook->user_data = GPOINTER_TO_SIZE (ctx);

  ctx->grafted_hook = hook;

  trampoline = (guint8 *) details->mach_header + hook->trampoline_offset;
  ctx->on_enter_trampoline =
      trampoline + RESIN_GRAFTED_HOOK_ON_ENTER_OFFSET (hook);
  ctx->on_leave_trampoline =
      trampoline + RESIN_GRAFTED_HOOK_ON_LEAVE_OFFSET (hook);
  ctx->on_invoke_trampoline =
      trampoline + RESIN_GRAFTED_HOOK_ON_INVOKE_OFFSET (hook);

  op->success = TRUE;

  return FALSE;
}

static ResinImportTarget *
resin_import_target_register (gpointer implementation)
{
  ResinImportTarget * target;

  target = g_slice_new (ResinImportTarget);
  target->implementation = implementation;
  target->ctx = NULL;
  target->entries = g_array_new (FALSE, FALSE, sizeof (ResinImportEntry));

  g_hash_table_insert (resin_import_targets, implementation, target);

  return target;
}

static void
resin_import_target_link (ResinImportTarget * self,
                        ResinFunctionContext * ctx)
{
  self->ctx = ctx;
  ctx->import_target = self;
}

static void
resin_import_target_free (ResinImportTarget * target)
{
  g_array_free (target->entries, TRUE);

  g_slice_free (ResinImportTarget, target);
}

static void
resin_import_target_activate_all (ResinImportTarget * self)
{
  GArray * entries = self->entries;
  guint i;

  for (i = 0; i != entries->len; i++)
  {
    const ResinImportEntry * entry = &g_array_index (entries, ResinImportEntry, i);
    resin_import_target_activate (self, entry);
  }
}

static void
resin_import_target_deactivate_all (ResinImportTarget * self)
{
  GArray * entries = self->entries;
  guint i;

  for (i = 0; i != entries->len; i++)
  {
    const ResinImportEntry * entry = &g_array_index (entries, ResinImportEntry, i);
    resin_import_target_deactivate (self, entry);
  }
}

static void
resin_import_target_maybe_activate (ResinImportTarget * self,
                                  const ResinImportEntry * entry)
{
  ResinFunctionContext * ctx = self->ctx;

  if (ctx == NULL || !ctx->activated)
    return;

  resin_import_target_activate (self, entry);
}

static void
resin_import_target_activate (ResinImportTarget * self,
                            const ResinImportEntry * entry)
{
  ResinFunctionContext * ctx = self->ctx;
  ResinGraftedImport * import = entry->import;
  gpointer * slot;
  guint8 * trampoline;
  mach_port_t self_task;
  ResinPageProtection prot;
  gboolean flip_needed;

  import->user_data = GPOINTER_TO_SIZE (ctx);

  slot = (gpointer *) ((guint8 *) entry->mach_header + import->slot_offset);

  trampoline = (guint8 *) entry->mach_header + import->trampoline_offset;
  ctx->on_enter_trampoline =
      trampoline + RESIN_GRAFTED_IMPORT_ON_ENTER_OFFSET (import);
  ctx->on_leave_trampoline =
      trampoline + RESIN_GRAFTED_IMPORT_ON_LEAVE_OFFSET (import);
  ctx->on_invoke_trampoline = self->implementation;

  self_task = mach_task_self ();

  if (!resin_darwin_query_protection (self_task, RESIN_ADDRESS (slot), &prot))
    return;

  flip_needed = (prot & RESIN_PAGE_WRITE) == 0;
  if (flip_needed)
  {
    if (!resin_try_mprotect (slot, 4, prot | RESIN_PAGE_WRITE))
      return;
  }

  *slot = ctx->on_enter_trampoline;

  if (flip_needed)
    resin_try_mprotect (slot, 4, prot);
}

static void
resin_import_target_deactivate (ResinImportTarget * self,
                              const ResinImportEntry * entry)
{
  mach_port_t self_task;
  ResinPageProtection prot;
  gboolean flip_needed;
  gpointer * slot =
      (gpointer *) ((guint8 *) entry->mach_header + entry->import->slot_offset);

  self_task = mach_task_self ();

  if (!resin_darwin_query_protection (self_task, RESIN_ADDRESS (slot), &prot))
    return;

  flip_needed = (prot & RESIN_PAGE_WRITE) == 0;
  if (flip_needed)
  {
    if (!resin_try_mprotect (slot, 4, prot | RESIN_PAGE_WRITE))
      return;
  }

  *slot = self->implementation;

  if (flip_needed)
    resin_try_mprotect (slot, 4, prot);
}

static void
resin_import_target_clear_user_data (ResinImportTarget * self)
{
  GArray * entries = self->entries;
  guint i;

  for (i = 0; i != entries->len; i++)
  {
    const ResinImportEntry * entry = &g_array_index (entries, ResinImportEntry, i);
    entry->import->user_data = 0;
  }
}

static void
resin_enumerate_grafted_segment_pairs (gconstpointer mach_header,
                                     ResinFoundGraftedSegmentPairFunc func,
                                     gpointer user_data)
{
  const struct mach_header_64 * mh;
  gconstpointer command;
  intptr_t slide;
  guint i;

  mh = mach_header;
  command = mh + 1;
  slide = 0;
  for (i = 0; i != mh->ncmds; i++)
  {
    const struct load_command * lc = command;

    if (lc->cmd == LC_SEGMENT_64)
    {
      const struct segment_command_64 * sc = command;

      if (strcmp (sc->segname, "__TEXT") == 0)
      {
        slide = (guint8 *) mach_header - (guint8 *) sc->vmaddr;
      }
      else if (g_str_has_prefix (sc->segname, "__KESTREL_DATA"))
      {
        ResinGraftedHeader * header = GSIZE_TO_POINTER (sc->vmaddr + slide);

        if (header->abi_version == RESIN_DARWIN_GRAFTER_ABI_VERSION)
        {
          ResinGraftedSegmentPairDetails d;

          d.mach_header = mh;

          d.header = header;

          d.hooks = (ResinGraftedHook *) (header + 1);
          d.num_hooks = header->num_hooks;

          d.imports = (ResinGraftedImport *) (d.hooks + header->num_hooks);
          d.num_imports = header->num_imports;

          if (!func (&d, user_data))
            return;
        }
      }
    }

    command = (const guint8 *) command + lc->cmdsize;
  }
}

static int
resin_compare_grafted_hook (const void * element_a,
                          const void * element_b)
{
  const ResinGraftedHook * a = element_a;
  const ResinGraftedHook * b = element_b;

  return (gssize) a->code_offset - (gssize) b->code_offset;
}

static gboolean
resin_is_system_module (const gchar * path)
{
  gboolean has_system_prefix;
  static gboolean api_initialized = FALSE;
  static bool (* dsc_contains_path) (const char * path) = NULL;

  has_system_prefix = g_str_has_prefix (path, "/System/") ||
      g_str_has_prefix (path, "/usr/lib/") ||
      g_str_has_prefix (path, "/Developer/") ||
      g_str_has_prefix (path, "/private/preboot/");
  if (has_system_prefix)
    return TRUE;

  if (!api_initialized)
  {
    dsc_contains_path =
        dlsym (RTLD_DEFAULT, "_dyld_shared_cache_contains_path");
    api_initialized = TRUE;
  }

  if (dsc_contains_path != NULL)
    return dsc_contains_path (path);

  return FALSE;
}

#else

gboolean
_resin_interceptor_backend_claim_grafted_trampoline (ResinInterceptorBackend * self,
                                                   ResinFunctionContext * ctx)
{
  return FALSE;
}

#endif

static gboolean
resin_interceptor_backend_prepare_trampoline (ResinInterceptorBackend * self,
                                            ResinFunctionContext * ctx,
                                            const ResinMemoryRange * code_range,
                                            gboolean force,
                                            gboolean * need_deflector,
                                            ResinInstrumentationError * error)
{
  ResinArm64FunctionContextData * data = RESIN_FCDATA (ctx);
  gpointer function_address = ctx->function_address;
  ResinRelocationScenario scenario =
      (ctx->scenario == RESIN_INTERCEPTOR_SCENARIO_OFFLINE)
      ? RESIN_SCENARIO_OFFLINE
      : RESIN_SCENARIO_ONLINE;
  gboolean full_redirect_possible;
  guint redirect_limit;

  *need_deflector = FALSE;

  data->min_reloc_bytes = 0;
  data->scratch_reg = ctx->scratch_register;

  if (ctx->write_redirect != NULL)
  {
    guint scan_bytes;

    scan_bytes = (ctx->redirect_space_hint != 0)
        ? ctx->redirect_space_hint
        : RESIN_INTERCEPTOR_MAX_REDIRECT_SIZE;
    resin_arm64_relocator_can_relocate_within (function_address,
        RESIN_ADDRESS (function_address), scan_bytes, scenario,
        ctx->relocation_policy, code_range, &data->available_space,
        &data->scratch_reg);
    if (ctx->redirect_space_hint != 0 &&
        data->available_space > ctx->redirect_space_hint)
      data->available_space = ctx->redirect_space_hint;
    if (data->available_space == 0)
    {
      *error = RESIN_INSTRUMENTATION_ERROR_INVALID_INSTRUCTION;
      return FALSE;
    }

    if (data->scratch_reg == ARM64_REG_INVALID)
    {
      data->scratch_reg = (ctx->scratch_register != ARM64_REG_INVALID)
          ? ctx->scratch_register
          : ARM64_REG_X16;
    }

    data->redirect_code_size = RESIN_INTERCEPTOR_FULL_REDIRECT_SIZE;
    ctx->trampoline_slice = resin_code_allocator_alloc_slice (self->allocator);
    if (ctx->trampoline_slice == NULL)
      goto policy_violation;
    ctx->redirect_code = g_malloc (data->available_space);

    return TRUE;
  }

  full_redirect_possible = resin_arm64_relocator_can_relocate_within (
      function_address, RESIN_ADDRESS (function_address),
      RESIN_INTERCEPTOR_FULL_REDIRECT_SIZE, scenario, ctx->relocation_policy,
      code_range, &redirect_limit, &data->scratch_reg);

#ifdef HAVE_LINUX
  if (ctx->type == RESIN_INTERCEPTOR_TYPE_DEFAULT && redirect_limit >= 8 &&
      data->scratch_reg != ARM64_REG_INVALID)
  {
    ResinAddressSpec spec;

    spec.near_address = function_address;
    spec.max_distance = RESIN_ARM64_B_MAX_DISTANCE;
    ctx->trampoline_slice = resin_code_allocator_try_alloc_slice_near (
        self->allocator, &spec, 0);
    if (ctx->trampoline_slice != NULL)
    {
      /* Relocate what the longer redirect would have, so create_trampoline
       * still recognizes LR-reading thunks and rewrites their LR read. */
      data->redirect_code_size = 4;
      data->min_reloc_bytes = full_redirect_possible
          ? RESIN_INTERCEPTOR_FULL_REDIRECT_SIZE
          : 8;
      return TRUE;
    }
  }
#endif

  if (full_redirect_possible)
  {
    data->redirect_code_size = RESIN_INTERCEPTOR_FULL_REDIRECT_SIZE;

    ctx->trampoline_slice = resin_code_allocator_alloc_slice (self->allocator);
  }
  else if (force)
  {
    data->redirect_code_size = RESIN_INTERCEPTOR_FULL_REDIRECT_SIZE;

    ctx->trampoline_slice = resin_code_allocator_alloc_slice (self->allocator);
    if (ctx->trampoline_slice == NULL)
      goto policy_violation;

    if (data->scratch_reg == ARM64_REG_INVALID)
    {
      data->scratch_reg = (ctx->scratch_register != ARM64_REG_INVALID)
          ? ctx->scratch_register
          : ARM64_REG_X16;
    }

    return TRUE;
  }
  else if (ctx->type == RESIN_INTERCEPTOR_TYPE_FAST)
  {
    /*
     * For fast interceptors, we must patch the target function to jump
     * directly to the replacement function, instead of using a trampoline.
     * This requires the jump instruction at the target site to reach the
     * replacement function's address.
     *
     * However, if there are only 4 or 8 bytes of space available for patching,
     * we cannot always emit a jump instruction that can reliably reach the
     * replacement function (since the distance may be too far for short-range
     * instructions). Therefore, we cannot proceed in this case.
     */
    *error = (redirect_limit == 0)
        ? RESIN_INSTRUMENTATION_ERROR_INVALID_INSTRUCTION
        : RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE;
    return FALSE;
  }
  else
  {
    ResinAddressSpec spec;
    gsize alignment;

    if (redirect_limit >= 8)
    {
      data->redirect_code_size = 8;

      spec.near_address = GSIZE_TO_POINTER (
          GPOINTER_TO_SIZE (function_address) &
          ~((gsize) (RESIN_ARM64_LOGICAL_PAGE_SIZE - 1)));
      spec.max_distance = RESIN_ARM64_ADRP_MAX_DISTANCE;
      alignment = RESIN_ARM64_LOGICAL_PAGE_SIZE;
    }
    else if (redirect_limit >= 4)
    {
      data->redirect_code_size = 4;

      spec.near_address = function_address;
      spec.max_distance = RESIN_ARM64_B_MAX_DISTANCE;
      alignment = 0;
    }
    else
    {
      *error = RESIN_INSTRUMENTATION_ERROR_INVALID_INSTRUCTION;
      return FALSE;
    }

    ctx->trampoline_slice = resin_code_allocator_try_alloc_slice_near (
        self->allocator, &spec, alignment);
    if (ctx->trampoline_slice == NULL)
    {
      ctx->trampoline_slice = resin_code_allocator_alloc_slice (self->allocator);
      *need_deflector = TRUE;
    }
  }

  if (ctx->trampoline_slice == NULL)
    goto policy_violation;

  if (data->scratch_reg == ARM64_REG_INVALID)
  {
    if (!force)
      goto no_scratch_reg;

    data->scratch_reg = (ctx->scratch_register != ARM64_REG_INVALID)
        ? ctx->scratch_register
        : ARM64_REG_X16;
  }

  return TRUE;

policy_violation:
  {
    *error = RESIN_INSTRUMENTATION_ERROR_POLICY_VIOLATION;
    return FALSE;
  }
no_scratch_reg:
  {
    *error = RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE;
    resin_code_slice_unref (ctx->trampoline_slice);
    ctx->trampoline_slice = NULL;
    return FALSE;
  }
}

gboolean
_resin_interceptor_backend_create_trampoline (ResinInterceptorBackend * self,
                                            ResinFunctionContext * ctx,
                                            gboolean force,
                                            ResinInstrumentationError * error)
{
  ResinArm64Writer * aw = &self->writer;
  ResinArm64Relocator * ar = &self->relocator;
  gpointer function_address = ctx->function_address;
  ResinArm64FunctionContextData * data = RESIN_FCDATA (ctx);
  ResinRelocationScenario scenario =
      (ctx->scenario == RESIN_INTERCEPTOR_SCENARIO_OFFLINE)
      ? RESIN_SCENARIO_OFFLINE
      : RESIN_SCENARIO_ONLINE;
  ResinMemoryRange code_range_storage;
  const ResinMemoryRange * code_range;
  gboolean need_deflector;
  arm64_reg leave_scratch_reg;
  ResinThunkSet * enter_thunks = NULL, * leave_thunks = NULL;
  gpointer deflector_target;
  GString * signature;
  gboolean is_eligible_for_lr_rewriting;
  guint reloc_bytes;

  code_range = resin_find_code_range (function_address, &code_range_storage)
      ? &code_range_storage
      : NULL;

  if (!resin_interceptor_backend_prepare_trampoline (self, ctx, code_range, force,
        &need_deflector, error))
    return FALSE;

  leave_scratch_reg = (ctx->scratch_register != ARM64_REG_INVALID)
      ? ctx->scratch_register
      : ARM64_REG_X16;

  if (ctx->type != RESIN_INTERCEPTOR_TYPE_FAST)
  {
    enter_thunks =
        resin_interceptor_backend_get_thunks (self, data->scratch_reg);
    leave_thunks = resin_interceptor_backend_get_thunks (self, leave_scratch_reg);
    if (enter_thunks == NULL || leave_thunks == NULL)
      goto policy_violation;
  }

  resin_arm64_writer_reset (aw, ctx->trampoline_slice->data);
  aw->pc = RESIN_ADDRESS (ctx->trampoline_slice->pc);

  if (ctx->type == RESIN_INTERCEPTOR_TYPE_FAST)
  {
    deflector_target = ctx->replacement_function;
  }
  else
  {
    ctx->on_enter_trampoline = resin_sign_code_pointer (
        (guint8 *) ctx->trampoline_slice->pc + resin_arm64_writer_offset (aw));
    deflector_target = ctx->on_enter_trampoline;
  }

  if (need_deflector)
  {
    ResinAddressSpec caller;
    gpointer return_address;
    gboolean dedicated;

    caller.near_address =
        (guint8 *) function_address + data->redirect_code_size - 4;
    caller.max_distance = RESIN_ARM64_B_MAX_DISTANCE;

    return_address = (guint8 *) function_address + data->redirect_code_size;

    dedicated = data->redirect_code_size == 4;

    ctx->trampoline_deflector = resin_code_allocator_alloc_deflector (
        self->allocator, &caller, return_address, deflector_target, dedicated);
    if (ctx->trampoline_deflector == NULL)
    {
      *error = RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE;
      resin_code_slice_unref (ctx->trampoline_slice);
      ctx->trampoline_slice = NULL;
      return FALSE;
    }

    resin_arm64_writer_put_pop_reg_reg (aw, ARM64_REG_X0, ARM64_REG_LR);
  }

  if (ctx->type != RESIN_INTERCEPTOR_TYPE_FAST)
  {
    arm64_reg scratch_reg = data->scratch_reg;

    resin_arm64_writer_put_ldr_reg_address (aw, scratch_reg, RESIN_ADDRESS (ctx));
    resin_arm64_writer_put_str_reg_reg_offset_mode (aw, scratch_reg,
        ARM64_REG_SP, -16, RESIN_INDEX_PRE_ADJUST);
    resin_arm64_writer_put_ldr_reg_address (aw, scratch_reg,
        RESIN_ADDRESS (resin_sign_code_pointer (enter_thunks->enter_thunk)));
    resin_arm64_writer_put_br_reg (aw, scratch_reg);

    ctx->on_leave_trampoline =
        (guint8 *) ctx->trampoline_slice->pc + resin_arm64_writer_offset (aw);

    resin_arm64_writer_put_ldr_reg_address (aw, leave_scratch_reg,
        RESIN_ADDRESS (ctx));
    resin_arm64_writer_put_str_reg_reg_offset_mode (aw, leave_scratch_reg,
        ARM64_REG_SP, -16, RESIN_INDEX_PRE_ADJUST);
    resin_arm64_writer_put_ldr_reg_address (aw, leave_scratch_reg,
        RESIN_ADDRESS (resin_sign_code_pointer (leave_thunks->leave_thunk)));
    resin_arm64_writer_put_br_reg (aw, leave_scratch_reg);

    resin_arm64_writer_flush (aw);
    g_assert (resin_arm64_writer_offset (aw) <= ctx->trampoline_slice->size);
  }

  ctx->on_invoke_trampoline = resin_sign_code_pointer (
      (guint8 *) ctx->trampoline_slice->pc + resin_arm64_writer_offset (aw));

  if (ctx->write_redirect != NULL &&
      !resin_interceptor_backend_write_custom_redirect (self, ctx,
        deflector_target))
  {
    *error = RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE;
    resin_code_slice_unref (ctx->trampoline_slice);
    ctx->trampoline_slice = NULL;
    return FALSE;
  }

  resin_arm64_relocator_reset (ar, function_address, aw);
  resin_arm64_relocator_set_scratch_reg (ar, data->scratch_reg);
  resin_arm64_relocator_set_code_range (ar, code_range);

  signature = g_string_sized_new (16);

  do
  {
    const cs_insn * insn;

    reloc_bytes = resin_arm64_relocator_read_one (ar, &insn);
    if (reloc_bytes == 0)
    {
      reloc_bytes = data->redirect_code_size;
      break;
    }

    if (signature->len != 0)
      g_string_append_c (signature, ';');
    g_string_append (signature, insn->mnemonic);
  }
  while (reloc_bytes < MAX (data->redirect_code_size, data->min_reloc_bytes));

  if (!resin_arm64_relocator_read_until_resumable (ar, scenario) && !force)
  {
    g_string_free (signature, TRUE);
    goto relocation_failed;
  }
  reloc_bytes = MAX (reloc_bytes, ar->input_cur - ar->input_start);

  /*
   * Try to deal with minimal thunks that determine their caller and pass
   * it along to some inner function. This is important to support hooking
   * dlopen() on Android, where the dynamic linker uses the caller address
   * to decide on namespace and whether to allow the particular library to
   * be used by a particular caller.
   *
   * Because we potentially replace LR in order to trap the return, we end
   * up breaking dlopen() in such cases. We work around this by detecting
   * LR being read, and replace that instruction with a load of the actual
   * caller.
   *
   * This is however a bit risky done blindly, so we try to limit the
   * scope to the bare minimum. A potentially better longer term solution
   * is to analyze the function and patch each point of return, so we don't
   * have to replace LR on entry. That is however a bit complex, so we
   * opt for this simpler solution for now.
   */
  is_eligible_for_lr_rewriting = strcmp (signature->str, "mov;b") == 0 ||
      g_str_has_prefix (signature->str, "stp;mov;mov;bl");

  g_string_free (signature, TRUE);

  if (is_eligible_for_lr_rewriting)
  {
    const cs_insn * insn;

    while ((insn = resin_arm64_relocator_peek_next_write_insn (ar)) != NULL)
    {
      const cs_arm64_op * source_op = &insn->detail->arm64.operands[1];

      if (insn->id == ARM64_INS_MOV &&
          source_op->type == ARM64_OP_REG &&
          source_op->reg == ARM64_REG_LR)
      {
        arm64_reg dst_reg = insn->detail->arm64.operands[0].reg;
        const guint reg_size = sizeof (gpointer);
        const guint reg_pair_size = 2 * reg_size;
        guint dst_reg_index, dst_reg_slot_index, dst_reg_offset_in_frame;

        resin_arm64_writer_put_push_all_x_registers (aw);

        resin_arm64_writer_put_call_address_with_arguments (aw,
            RESIN_ADDRESS (_resin_interceptor_translate_top_return_address), 1,
            RESIN_ARG_REGISTER, ARM64_REG_LR);

        if (dst_reg >= ARM64_REG_X0 && dst_reg <= ARM64_REG_X28)
        {
          dst_reg_index = dst_reg - ARM64_REG_X0;
        }
        else
        {
          g_assert (dst_reg >= ARM64_REG_X29 && dst_reg <= ARM64_REG_X30);

          dst_reg_index = dst_reg - ARM64_REG_X29;
        }

        dst_reg_slot_index = (dst_reg_index * reg_size) / reg_pair_size;

        dst_reg_offset_in_frame = (15 - dst_reg_slot_index) * reg_pair_size;
        if (dst_reg_index % 2 != 0)
          dst_reg_offset_in_frame += reg_size;

        resin_arm64_writer_put_str_reg_reg_offset (aw, ARM64_REG_X0, ARM64_REG_SP,
            dst_reg_offset_in_frame);

        resin_arm64_writer_put_pop_all_x_registers (aw);

        resin_arm64_relocator_skip_one (ar);
      }
      else
      {
        resin_arm64_relocator_write_one (ar);
      }
    }
  }
  else
  {
    resin_arm64_relocator_write_all (ar);
  }

  if (!ar->eoi)
  {
    ResinAddress resume_at;
    arm64_reg exit_reg;

    resume_at = RESIN_ADDRESS (function_address) + reloc_bytes;

    exit_reg = resin_arm64_relocator_pick_exit_reg (ar, resume_at);
    if (exit_reg == ARM64_REG_INVALID)
      exit_reg = data->scratch_reg;

    resin_arm64_writer_put_ldr_reg_address (aw, exit_reg,
        resin_sign_code_address (resume_at));
    resin_arm64_writer_put_jmp_reg (aw, exit_reg);
  }

  resin_arm64_writer_flush (aw);
  g_assert (resin_arm64_writer_offset (aw) <= ctx->trampoline_slice->size);

  ctx->overwritten_prologue_len = reloc_bytes;
  ctx->overwritten_prologue = g_malloc (reloc_bytes);
  resin_memcpy (ctx->overwritten_prologue, function_address, reloc_bytes);

  return TRUE;

policy_violation:
  {
    *error = RESIN_INSTRUMENTATION_ERROR_POLICY_VIOLATION;
    _resin_interceptor_backend_destroy_trampoline (self, ctx);
    return FALSE;
  }
relocation_failed:
  {
    *error = RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE;
    resin_code_slice_unref (ctx->trampoline_slice);
    resin_code_deflector_unref (ctx->trampoline_deflector);
    ctx->trampoline_slice = NULL;
    ctx->trampoline_deflector = NULL;
    return FALSE;
  }
}

static gboolean
resin_find_code_range (gconstpointer address,
                     ResinMemoryRange * range)
{
  ResinModule * module;

  module = resin_process_find_module_by_address (RESIN_ADDRESS (address));
  if (module == NULL)
    return FALSE;

  *range = *resin_module_get_range (module);

  g_object_unref (module);

  return TRUE;
}

static gboolean
resin_interceptor_backend_write_custom_redirect (ResinInterceptorBackend * self,
                                               ResinFunctionContext * ctx,
                                               gpointer target)
{
  ResinArm64FunctionContextData * data = RESIN_FCDATA (ctx);
  ResinRedirectWriteResult result;
  ResinArm64Writer rw;
  ResinRedirectWriteDetails details;

  resin_arm64_writer_init (&rw, ctx->redirect_code);
  rw.pc = RESIN_ADDRESS (ctx->function_address);

  details.writer = &rw;
  details.target = target;
  details.scratch_register = data->scratch_reg;
  details.capacity = data->available_space;

  result = ctx->write_redirect (&details, ctx->write_redirect_data);

  resin_arm64_writer_flush (&rw);
  data->redirect_code_size = resin_arm64_writer_offset (&rw);
  resin_arm64_writer_clear (&rw);

  g_assert (data->redirect_code_size <= data->available_space);

  return result == RESIN_REDIRECT_WRITTEN;
}

void
_resin_interceptor_backend_destroy_trampoline (ResinInterceptorBackend * self,
                                             ResinFunctionContext * ctx)
{
#ifdef HAVE_DARWIN
  if (ctx->grafted_hook != NULL)
  {
    ResinGraftedHook * func = ctx->grafted_hook;
    func->user_data = 0;
    return;
  }

  if (ctx->import_target != NULL)
  {
    resin_import_target_clear_user_data (ctx->import_target);
    return;
  }
#endif

  resin_code_slice_unref (ctx->trampoline_slice);
  resin_code_deflector_unref (ctx->trampoline_deflector);
  ctx->trampoline_slice = NULL;
  ctx->trampoline_deflector = NULL;
}

void
_resin_interceptor_backend_activate_trampoline (ResinInterceptorBackend * self,
                                              ResinFunctionContext * ctx,
                                              gpointer prologue)
{
  ResinArm64Writer * aw = &self->writer;
  ResinArm64FunctionContextData * data = RESIN_FCDATA (ctx);
  ResinAddress on_enter, on_enter_bare;

  if (ctx->type == RESIN_INTERCEPTOR_TYPE_FAST)
    on_enter = RESIN_ADDRESS (ctx->replacement_function);
  else
    on_enter = RESIN_ADDRESS (ctx->on_enter_trampoline);
  on_enter_bare =
      RESIN_ADDRESS (resin_strip_code_pointer (GSIZE_TO_POINTER (on_enter)));

#ifdef HAVE_DARWIN
  if (ctx->grafted_hook != NULL)
  {
    _resin_grafted_hook_activate (ctx->grafted_hook);
    return;
  }

  if (ctx->import_target != NULL)
  {
    resin_import_target_activate_all (ctx->import_target);
    return;
  }
#endif

  resin_arm64_writer_reset (aw, prologue);
  aw->pc = RESIN_ADDRESS (ctx->function_address);

  if (ctx->write_redirect != NULL)
  {
    resin_arm64_writer_put_bytes (aw, ctx->redirect_code,
        data->redirect_code_size);
  }
  else if (ctx->trampoline_deflector != NULL)
  {
    if (data->redirect_code_size == 8)
    {
      resin_arm64_writer_put_push_reg_reg (aw, ARM64_REG_X0, ARM64_REG_LR);
      resin_arm64_writer_put_bl_imm (aw,
          RESIN_ADDRESS (ctx->trampoline_deflector->trampoline));
    }
    else
    {
      g_assert (data->redirect_code_size == 4);
      resin_arm64_writer_put_b_imm (aw,
          RESIN_ADDRESS (ctx->trampoline_deflector->trampoline));
    }
  }
  else
  {
    switch (data->redirect_code_size)
    {
      case 4:
        resin_arm64_writer_put_b_imm (aw, on_enter_bare);
        break;
      case 8:
        resin_arm64_writer_put_adrp_reg_address (aw, data->scratch_reg,
            on_enter_bare);
        resin_arm64_writer_put_jmp_reg_no_auth (aw, data->scratch_reg);
        break;
      case RESIN_INTERCEPTOR_FULL_REDIRECT_SIZE:
        resin_arm64_writer_put_ldr_reg_address (aw, data->scratch_reg, on_enter);
        resin_arm64_writer_put_jmp_reg (aw, data->scratch_reg);
        break;
      default:
        g_assert_not_reached ();
    }
  }

  resin_arm64_writer_flush (aw);
  g_assert (resin_arm64_writer_offset (aw) <= data->redirect_code_size);
}

void
_resin_interceptor_backend_deactivate_trampoline (ResinInterceptorBackend * self,
                                                ResinFunctionContext * ctx,
                                                gpointer prologue)
{
  ResinArm64FunctionContextData * data = RESIN_FCDATA (ctx);

#ifdef HAVE_DARWIN
  if (ctx->grafted_hook != NULL)
  {
    _resin_grafted_hook_deactivate (ctx->grafted_hook);
    return;
  }

  if (ctx->import_target != NULL)
  {
    resin_import_target_deactivate_all (ctx->import_target);
    return;
  }
#endif

  if (data->redirect_code_size == 4)
  {
    *((guint32 *) prologue) = *((guint32 *) ctx->overwritten_prologue);
  }
  else
  {
    resin_memcpy (prologue, ctx->overwritten_prologue,
        ctx->overwritten_prologue_len);
  }
}

gpointer
_resin_interceptor_backend_get_function_address (ResinFunctionContext * ctx)
{
  return ctx->function_address;
}

gpointer
_resin_interceptor_backend_resolve_redirect (ResinInterceptorBackend * self,
                                           gpointer address)
{
  gpointer target;

  target = resin_arm64_reader_try_get_relative_jump_target (address);
  if (target == NULL)
  {
    target = resin_arm64_reader_try_get_indirect_jump_target (address);
    if (target != NULL && resin_is_plt_header (resin_strip_code_pointer (target)))
      target = NULL;
  }

  return target;
}

gsize
_resin_interceptor_backend_detect_hook_size (gconstpointer code,
                                           csh capstone,
                                           cs_insn * insn)
{
  const cs_arm64 * arm64 = &insn->detail->arm64;
  const uint8_t * start, * cursor;
  size_t size;
  uint64_t addr;
  arm64_reg expecting_branch_to_trampoline_in_reg = ARM64_REG_INVALID;
  gsize inline_data_size = 0;
  gboolean expecting_call_to_shared_deflector = FALSE;

  start = code;
  cursor = start;
  size = 16;
  addr = GPOINTER_TO_SIZE (cursor);

  if (!cs_disasm_iter (capstone, &cursor, &size, &addr, insn))
    return 0;
  switch (insn->id)
  {
    case ARM64_INS_B:
      return cursor - start;
    case ARM64_INS_ADRP:
    case ARM64_INS_LDR:
      expecting_branch_to_trampoline_in_reg = arm64->operands[0].reg;
      if (insn->id == ARM64_INS_LDR)
        inline_data_size = 8;
      break;
    case ARM64_INS_STP:
      expecting_call_to_shared_deflector =
          arm64->operands[0].reg == ARM64_REG_X0 &&
          arm64->operands[1].reg == ARM64_REG_LR;
      break;
    default:
      break;
  }

  if (!cs_disasm_iter (capstone, &cursor, &size, &addr, insn))
    return 0;
  switch (insn->id)
  {
    case ARM64_INS_BR:
    case ARM64_INS_BRAAZ:
      if (arm64->operands[0].reg == expecting_branch_to_trampoline_in_reg)
        return (cursor - start) + inline_data_size;
      break;
    case ARM64_INS_BL:
      if (expecting_call_to_shared_deflector)
        return cursor - start;
      break;
    default:
      break;
  }

  return 0;
}

static gboolean
resin_is_plt_header (gconstpointer address)
{
  const guint32 * code = address;

  if (GUINT32_FROM_LE (code[0]) == RESIN_BTI_C)
    code++;

  return GUINT32_FROM_LE (code[0]) == RESIN_STP_X16_X30_SP_PRE_DEC_16;
}

static ResinThunkSet *
resin_interceptor_backend_get_thunks (ResinInterceptorBackend * self,
                                    arm64_reg scratch_reg)
{
  ResinThunkSet * thunks;

  thunks = g_hash_table_lookup (self->thunks_by_scratch_reg,
      GINT_TO_POINTER (scratch_reg));
  if (thunks == NULL)
  {
    thunks = resin_thunk_set_new (self, scratch_reg);
    if (thunks == NULL)
      return NULL;
    g_hash_table_insert (self->thunks_by_scratch_reg,
        GINT_TO_POINTER (scratch_reg), thunks);
  }

  return thunks;
}

static ResinThunkSet *
resin_thunk_set_new (ResinInterceptorBackend * backend,
                   arm64_reg scratch_reg)
{
  ResinThunkSet * thunks;
  gsize page_size, code_size;
  ResinPageProtection protection;
  gpointer page;
  ResinMemoryRange range;
  ResinEmitThunksContext ctx;

  page_size = resin_query_page_size ();
  code_size = page_size;

  protection = resin_memory_can_remap_writable () ? RESIN_PAGE_RX : RESIN_PAGE_RW;

  page = resin_memory_allocate (NULL, code_size, page_size, protection);
  if (page == NULL)
    return NULL;

  thunks = g_slice_new (ResinThunkSet);
  thunks->page = page;

  range.base_address = RESIN_ADDRESS (thunks->page);
  range.size = code_size;
  resin_cloak_add_range (&range);

  ctx.backend = backend;
  ctx.thunks = thunks;
  ctx.scratch_reg = scratch_reg;
  resin_memory_patch_code (thunks->page, 1024,
      (ResinMemoryPatchApplyFunc) resin_emit_thunks, &ctx);

  return thunks;
}

static void
resin_thunk_set_free (ResinThunkSet * thunks)
{
  resin_memory_free (thunks->page, resin_query_page_size ());

  g_slice_free (ResinThunkSet, thunks);
}

static void
resin_emit_thunks (gpointer mem,
                 ResinEmitThunksContext * ctx)
{
  ResinThunkSet * thunks = ctx->thunks;
  ResinArm64Writer * aw = &ctx->backend->writer;
  arm64_reg scratch_reg = ctx->scratch_reg;

  thunks->enter_thunk = thunks->page;
  resin_arm64_writer_reset (aw, mem);
  aw->pc = RESIN_ADDRESS (thunks->enter_thunk);
  resin_emit_enter_thunk (aw, scratch_reg);
  resin_arm64_writer_flush (aw);

  thunks->leave_thunk =
      (guint8 *) thunks->enter_thunk + resin_arm64_writer_offset (aw);
  resin_emit_leave_thunk (aw, scratch_reg);
  resin_arm64_writer_flush (aw);
}

static void
resin_emit_enter_thunk (ResinArm64Writer * aw,
                      arm64_reg scratch_reg)
{
  resin_arm64_writer_put_bti (aw);

  resin_arm64_writer_put_ldr_reg_reg_offset (aw, scratch_reg, ARM64_REG_SP, 0);

  resin_emit_prolog (aw);

  resin_emit_load_function_context (aw, scratch_reg);
  resin_arm64_writer_put_add_reg_reg_imm (aw, ARM64_REG_X1, ARM64_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT);
  resin_arm64_writer_put_add_reg_reg_imm (aw, ARM64_REG_X2, ARM64_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT + G_STRUCT_OFFSET (ResinCpuContext, lr));
  resin_arm64_writer_put_add_reg_reg_imm (aw, ARM64_REG_X3, ARM64_REG_SP,
      RESIN_FRAME_OFFSET_NEXT_HOP);

  resin_arm64_writer_put_call_address_with_arguments (aw,
      RESIN_ADDRESS (_resin_function_context_begin_invocation), 4,
      RESIN_ARG_REGISTER, ARM64_REG_X0,
      RESIN_ARG_REGISTER, ARM64_REG_X1,
      RESIN_ARG_REGISTER, ARM64_REG_X2,
      RESIN_ARG_REGISTER, ARM64_REG_X3);

  resin_emit_epilog (aw, scratch_reg);
}

static void
resin_emit_leave_thunk (ResinArm64Writer * aw,
                      arm64_reg scratch_reg)
{
  resin_arm64_writer_put_bti (aw);

  resin_arm64_writer_put_ldr_reg_reg_offset (aw, scratch_reg, ARM64_REG_SP, 0);

  resin_emit_prolog (aw);

  resin_emit_load_function_context (aw, scratch_reg);
  resin_arm64_writer_put_add_reg_reg_imm (aw, ARM64_REG_X1, ARM64_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT);
  resin_arm64_writer_put_add_reg_reg_imm (aw, ARM64_REG_X2, ARM64_REG_SP,
      RESIN_FRAME_OFFSET_NEXT_HOP);

  resin_arm64_writer_put_call_address_with_arguments (aw,
      RESIN_ADDRESS (_resin_function_context_end_invocation), 3,
      RESIN_ARG_REGISTER, ARM64_REG_X0,
      RESIN_ARG_REGISTER, ARM64_REG_X1,
      RESIN_ARG_REGISTER, ARM64_REG_X2);

  resin_emit_epilog (aw, scratch_reg);
}

static void
resin_emit_prolog (ResinArm64Writer * aw)
{
  gint i;

  /*
   * Set up our stack frame, with the next_hop slot already pushed by the
   * caller's dispatch sequence (also holding the function context pointer
   * on entry):
   *
   * [in: function context / frame pointer chain entry, out: next_hop]
   * [in/out: cpu_context]
   */

#ifndef G_OS_NONE
  /* Store vector registers */
  for (i = 30; i != -2; i -= 2)
    resin_arm64_writer_put_push_reg_reg (aw, ARM64_REG_Q0 + i, ARM64_REG_Q1 + i);
#endif

  /* Store X1-X28, FP, and LR */
  resin_arm64_writer_put_push_reg_reg (aw, ARM64_REG_FP, ARM64_REG_LR);
  for (i = 27; i != -1; i -= 2)
    resin_arm64_writer_put_push_reg_reg (aw, ARM64_REG_X0 + i, ARM64_REG_X1 + i);

  /* Store NZCV and X0 */
  resin_arm64_writer_put_mov_reg_nzcv (aw, ARM64_REG_X1);
  resin_arm64_writer_put_push_reg_reg (aw, ARM64_REG_X1, ARM64_REG_X0);

  /* PC placeholder and SP */
  resin_arm64_writer_put_add_reg_reg_imm (aw, ARM64_REG_X0,
      ARM64_REG_SP, sizeof (ResinCpuContext) -
      G_STRUCT_OFFSET (ResinCpuContext, nzcv) + 16);
  resin_arm64_writer_put_push_reg_reg (aw, ARM64_REG_XZR, ARM64_REG_X0);

  /* Frame pointer chain entry */
  resin_arm64_writer_put_str_reg_reg_offset (aw, ARM64_REG_LR, ARM64_REG_SP,
      sizeof (ResinCpuContext) + 8);
  resin_arm64_writer_put_str_reg_reg_offset (aw, ARM64_REG_FP, ARM64_REG_SP,
      sizeof (ResinCpuContext) + 0);
  resin_arm64_writer_put_add_reg_reg_imm (aw, ARM64_REG_FP, ARM64_REG_SP,
      sizeof (ResinCpuContext));
}

static void
resin_emit_load_function_context (ResinArm64Writer * aw,
                                arm64_reg scratch_reg)
{
  resin_arm64_writer_put_ldr_reg_reg_offset (aw, ARM64_REG_X0, ARM64_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT + G_STRUCT_OFFSET (ResinCpuContext, x) +
      (scratch_reg - ARM64_REG_X0) * sizeof (guint64));
}

static void
resin_emit_epilog (ResinArm64Writer * aw,
                 arm64_reg scratch_reg)
{
  guint i;

  /* Skip PC and SP */
  resin_arm64_writer_put_add_reg_reg_imm (aw, ARM64_REG_SP, ARM64_REG_SP, 16);

  /* Restore NZCV and X0 */
  resin_arm64_writer_put_pop_reg_reg (aw, ARM64_REG_X1, ARM64_REG_X0);
  resin_arm64_writer_put_mov_nzcv_reg (aw, ARM64_REG_X1);

  /* Restore X1-X28, FP, and LR */
  for (i = 1; i != 29; i += 2)
    resin_arm64_writer_put_pop_reg_reg (aw, ARM64_REG_X0 + i, ARM64_REG_X1 + i);
  resin_arm64_writer_put_pop_reg_reg (aw, ARM64_REG_FP, ARM64_REG_LR);

#ifndef G_OS_NONE
  /* Restore vector registers */
  for (i = 0; i != 32; i += 2)
    resin_arm64_writer_put_pop_reg_reg (aw, ARM64_REG_Q0 + i, ARM64_REG_Q1 + i);
#endif

  resin_arm64_writer_put_ldr_reg_reg_offset_mode (aw, scratch_reg, ARM64_REG_SP,
      16, RESIN_INDEX_POST_ADJUST);
  resin_arm64_writer_put_jmp_reg (aw, scratch_reg);
}
