/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2025 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2026 Kaz Wolfe <root@kazwolfe.io>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resininterceptor-priv.h"

#include "resinarmreader.h"
#include "resinarmreg.h"
#include "resinarmrelocator.h"
#include "resinarmwriter.h"
#include "resinlibc.h"
#include "resinmemory.h"
#include "resinthumbreader.h"
#include "resinthumbrelocator.h"
#include "resinthumbwriter.h"

#include <string.h>
#include <unistd.h>

#define RESIN_INTERCEPTOR_ARM_FULL_REDIRECT_SIZE   (4 + 4)
#define RESIN_INTERCEPTOR_ARM_TINY_REDIRECT_SIZE   (4)
#define RESIN_INTERCEPTOR_THUMB_FULL_REDIRECT_SIZE (8)
#define RESIN_INTERCEPTOR_THUMB1_FULL_REDIRECT_SIZE (12)
#define RESIN_INTERCEPTOR_THUMB_LINK_REDIRECT_SIZE (6)
#define RESIN_INTERCEPTOR_THUMB_TINY_REDIRECT_SIZE (4)

#define RESIN_THUMB1_BL_MAX_DISTANCE 0x003ffffe

#define FUNCTION_CONTEXT_ADDRESS_IS_THUMB(ctx) ( \
    (GPOINTER_TO_SIZE (ctx->function_address) & 0x1) == 0x1)

#define RESIN_FRAME_OFFSET_NEXT_HOP 0
#define RESIN_FRAME_OFFSET_CPU_CONTEXT \
    (RESIN_FRAME_OFFSET_NEXT_HOP + (2 * sizeof (gpointer)))

#define RESIN_FCDATA(context) \
    ((ResinArmFunctionContextData *) (context)->backend_data.storage)

typedef struct _ResinArmFunctionContextData ResinArmFunctionContextData;

struct _ResinInterceptorBackend
{
  ResinCodeAllocator * allocator;

  ResinArmWriter arm_writer;
  ResinArmRelocator arm_relocator;

  ResinThumbWriter thumb_writer;
  ResinThumbRelocator thumb_relocator;

  ResinCodeSlice * arm_thunks;
  ResinCodeSlice * thumb_thunks;

  gpointer enter_thunk_arm;
  gpointer enter_thunk_thumb;
  gpointer leave_thunk_arm;
  gpointer leave_thunk_thumb;
};

struct _ResinArmFunctionContextData
{
  guint full_redirect_size;
  guint redirect_code_size;
  guint available_space;
};

G_STATIC_ASSERT (sizeof (ResinArmFunctionContextData)
    <= sizeof (ResinFunctionContextBackendData));

static guint resin_interceptor_backend_compute_thumb_full_redirect_size (
    ResinInterceptorBackend * self, gpointer function_address);
static gboolean resin_interceptor_backend_has_thumb2 (
    ResinInterceptorBackend * self);
static gboolean resin_interceptor_backend_emit_arm_trampolines (
    ResinInterceptorBackend * self, ResinFunctionContext * ctx,
    gpointer function_address);
static gboolean resin_interceptor_backend_emit_thumb_trampolines (
    ResinInterceptorBackend * self, ResinFunctionContext * ctx,
    gpointer function_address);
static void resin_emit_thumb_lr_translation (ResinThumbWriter * tw,
    arm_reg dst_reg);
static void resin_emit_thumb_lr_translation_in_arm_state (ResinThumbWriter * tw,
    const arm_reg * saved_regs, guint n_saved_regs, arm_reg nzcvq_reg,
    arm_reg dst_reg);
static gboolean resin_interceptor_backend_write_arm_custom_redirect (
    ResinInterceptorBackend * self, ResinFunctionContext * ctx, gpointer target);
static gboolean resin_interceptor_backend_write_thumb_custom_redirect (
    ResinInterceptorBackend * self, ResinFunctionContext * ctx, gpointer target);

static gboolean resin_interceptor_backend_create_thunks (
    ResinInterceptorBackend * self);
static void resin_interceptor_backend_destroy_thunks (
    ResinInterceptorBackend * self);

static void resin_emit_arm_enter_thunk (ResinArmWriter * aw);
static void resin_emit_thumb_enter_thunk (ResinThumbWriter * tw);
static void resin_emit_arm_leave_thunk (ResinArmWriter * aw);
static void resin_emit_thumb_leave_thunk (ResinThumbWriter * tw);

static void resin_emit_arm_push_cpu_context_high_part (ResinArmWriter * aw);
static void resin_emit_thumb_push_cpu_context_high_part (ResinThumbWriter * tw);
static void resin_emit_arm_prolog (ResinArmWriter * aw);
static void resin_emit_thumb_prolog (ResinThumbWriter * tw);
static void resin_emit_arm_epilog (ResinArmWriter * aw);
static void resin_emit_thumb_epilog (ResinThumbWriter * tw);

ResinInterceptorBackend *
_resin_interceptor_backend_create (GRecMutex * mutex,
                                 ResinCodeAllocator * allocator)
{
  ResinInterceptorBackend * backend;

  backend = g_slice_new (ResinInterceptorBackend);
  backend->allocator = allocator;

  resin_arm_writer_init (&backend->arm_writer, NULL);
  backend->arm_writer.cpu_features = resin_query_cpu_features ();
  resin_arm_relocator_init (&backend->arm_relocator, NULL, &backend->arm_writer);

  resin_thumb_writer_init (&backend->thumb_writer, NULL);
  resin_thumb_relocator_init (&backend->thumb_relocator, NULL,
      &backend->thumb_writer);

  if (!resin_interceptor_backend_create_thunks (backend))
    goto thunk_allocation_failed;

  return backend;

thunk_allocation_failed:
  {
    resin_thumb_relocator_clear (&backend->thumb_relocator);
    resin_thumb_writer_clear (&backend->thumb_writer);
    resin_arm_relocator_clear (&backend->arm_relocator);
    resin_arm_writer_clear (&backend->arm_writer);
    g_slice_free (ResinInterceptorBackend, backend);
    return NULL;
  }
}

void
_resin_interceptor_backend_destroy (ResinInterceptorBackend * backend)
{
  resin_interceptor_backend_destroy_thunks (backend);

  resin_thumb_relocator_clear (&backend->thumb_relocator);
  resin_thumb_writer_clear (&backend->thumb_writer);

  resin_arm_relocator_clear (&backend->arm_relocator);
  resin_arm_writer_clear (&backend->arm_writer);

  g_slice_free (ResinInterceptorBackend, backend);
}

gboolean
_resin_interceptor_backend_claim_grafted_trampoline (ResinInterceptorBackend * self,
                                                   ResinFunctionContext * ctx)
{
  return FALSE;
}

static gboolean
resin_interceptor_backend_prepare_trampoline (ResinInterceptorBackend * self,
                                            ResinFunctionContext * ctx,
                                            gboolean force,
                                            ResinInstrumentationError * error)
{
  ResinArmFunctionContextData * data = RESIN_FCDATA (ctx);
  gpointer function_address;
  gboolean is_thumb;
  ResinRelocationScenario scenario;
  guint redirect_limit;

  function_address = _resin_interceptor_backend_get_function_address (ctx);
  is_thumb = FUNCTION_CONTEXT_ADDRESS_IS_THUMB (ctx);
  scenario = (ctx->scenario == RESIN_INTERCEPTOR_SCENARIO_OFFLINE)
      ? RESIN_SCENARIO_OFFLINE
      : RESIN_SCENARIO_ONLINE;

  if (ctx->write_redirect != NULL)
  {
    guint scan_bytes;

    scan_bytes = (ctx->redirect_space_hint != 0)
        ? ctx->redirect_space_hint
        : RESIN_INTERCEPTOR_MAX_REDIRECT_SIZE;
    if (is_thumb)
    {
      data->full_redirect_size =
          resin_interceptor_backend_compute_thumb_full_redirect_size (self,
            function_address);
      resin_thumb_relocator_can_relocate (function_address, scan_bytes, scenario,
          &data->available_space);
    }
    else
    {
      data->full_redirect_size = RESIN_INTERCEPTOR_ARM_FULL_REDIRECT_SIZE;
      resin_arm_relocator_can_relocate (function_address, scan_bytes,
          &data->available_space);
    }
    if (ctx->redirect_space_hint != 0 &&
        data->available_space > ctx->redirect_space_hint)
      data->available_space = ctx->redirect_space_hint;
    if (data->available_space == 0)
    {
      *error = RESIN_INSTRUMENTATION_ERROR_INVALID_INSTRUCTION;
      return FALSE;
    }

    data->redirect_code_size = data->full_redirect_size;
    ctx->trampoline_slice = resin_code_allocator_alloc_slice (self->allocator);
    if (ctx->trampoline_slice == NULL)
      goto policy_violation;
    ctx->redirect_code = g_malloc (data->available_space);

    return TRUE;
  }

  if (is_thumb)
  {
    data->full_redirect_size =
        resin_interceptor_backend_compute_thumb_full_redirect_size (self,
          function_address);

    resin_thumb_relocator_can_relocate (function_address,
        data->full_redirect_size, scenario, &redirect_limit);
    if (ctx->redirect_space_hint != 0)
      redirect_limit = MIN (redirect_limit, ctx->redirect_space_hint);

    if (redirect_limit >= data->full_redirect_size)
    {
      data->redirect_code_size = data->full_redirect_size;
    }
    else if (force)
    {
      data->redirect_code_size = data->full_redirect_size;
    }
    else
    {
      if (redirect_limit >= RESIN_INTERCEPTOR_THUMB_LINK_REDIRECT_SIZE)
        data->redirect_code_size = RESIN_INTERCEPTOR_THUMB_LINK_REDIRECT_SIZE;
      else if (redirect_limit >= RESIN_INTERCEPTOR_THUMB_TINY_REDIRECT_SIZE &&
          resin_interceptor_backend_has_thumb2 (self))
        data->redirect_code_size = RESIN_INTERCEPTOR_THUMB_TINY_REDIRECT_SIZE;
      else
      {
        *error = (redirect_limit == 0)
            ? RESIN_INSTRUMENTATION_ERROR_INVALID_INSTRUCTION
            : RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE;
        return FALSE;
      }
    }
  }
  else
  {
    data->full_redirect_size = RESIN_INTERCEPTOR_ARM_FULL_REDIRECT_SIZE;

    resin_arm_relocator_can_relocate (function_address,
        data->full_redirect_size, &redirect_limit);
    if (ctx->redirect_space_hint != 0)
      redirect_limit = MIN (redirect_limit, ctx->redirect_space_hint);

    if (redirect_limit >= data->full_redirect_size)
    {
      data->redirect_code_size = data->full_redirect_size;
    }
    else if (force)
    {
      data->redirect_code_size = data->full_redirect_size;
    }
    else
    {
      ResinAddressSpec spec;

      if (redirect_limit >= RESIN_INTERCEPTOR_ARM_TINY_REDIRECT_SIZE)
        data->redirect_code_size = RESIN_INTERCEPTOR_ARM_TINY_REDIRECT_SIZE;
      else
      {
        *error = (redirect_limit == 0)
            ? RESIN_INSTRUMENTATION_ERROR_INVALID_INSTRUCTION
            : RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE;
        return FALSE;
      }

      spec.near_address = function_address + 8;
      spec.max_distance = RESIN_ARM_B_MAX_DISTANCE;
      ctx->trampoline_slice = resin_code_allocator_try_alloc_slice_near (
          self->allocator, &spec, 0);
      if (ctx->trampoline_slice != NULL)
        return TRUE;
    }
  }

  ctx->trampoline_slice = resin_code_allocator_alloc_slice (self->allocator);
  if (ctx->trampoline_slice == NULL)
    goto policy_violation;

  return TRUE;

policy_violation:
  {
    *error = RESIN_INSTRUMENTATION_ERROR_POLICY_VIOLATION;
    return FALSE;
  }
}

static guint
resin_interceptor_backend_compute_thumb_full_redirect_size (
    ResinInterceptorBackend * self,
    gpointer function_address)
{
  guint size;

  size = resin_interceptor_backend_has_thumb2 (self)
      ? RESIN_INTERCEPTOR_THUMB_FULL_REDIRECT_SIZE
      : RESIN_INTERCEPTOR_THUMB1_FULL_REDIRECT_SIZE;
  if ((GPOINTER_TO_SIZE (function_address) & 3) != 0)
    size += 2;

  return size;
}

static gboolean
resin_interceptor_backend_has_thumb2 (ResinInterceptorBackend * self)
{
  return (self->thumb_writer.cpu_features & RESIN_CPU_THUMB2) != 0;
}

gboolean
_resin_interceptor_backend_create_trampoline (ResinInterceptorBackend * self,
                                            ResinFunctionContext * ctx,
                                            gboolean force,
                                            ResinInstrumentationError * error)
{
  gpointer func;
  gboolean success;

  func = _resin_interceptor_backend_get_function_address (ctx);

  if (!resin_interceptor_backend_prepare_trampoline (self, ctx, force, error))
    return FALSE;

  if (FUNCTION_CONTEXT_ADDRESS_IS_THUMB (ctx))
    success = resin_interceptor_backend_emit_thumb_trampolines (self, ctx, func);
  else
    success = resin_interceptor_backend_emit_arm_trampolines (self, ctx, func);
  if (!success)
  {
    *error = RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE;
    return FALSE;
  }

  ctx->overwritten_prologue = g_malloc (ctx->overwritten_prologue_len);
  resin_memcpy (ctx->overwritten_prologue, func, ctx->overwritten_prologue_len);

  return TRUE;
}

static gboolean
resin_interceptor_backend_emit_arm_trampolines (ResinInterceptorBackend * self,
                                              ResinFunctionContext * ctx,
                                              gpointer function_address)
{
  ResinArmFunctionContextData * data = RESIN_FCDATA (ctx);
  ResinArmWriter * aw = &self->arm_writer;
  ResinArmRelocator * ar = &self->arm_relocator;
  gpointer deflector_target;
  guint reloc_bytes;

  resin_arm_writer_reset (aw, ctx->trampoline_slice->data);
  aw->pc = RESIN_ADDRESS (ctx->trampoline_slice->pc);

  if (ctx->type == RESIN_INTERCEPTOR_TYPE_FAST)
  {
    deflector_target = ctx->replacement_function;
  }
  else
  {
    ctx->on_enter_trampoline =
        ctx->trampoline_slice->pc + resin_arm_writer_offset (aw);
    deflector_target = ctx->on_enter_trampoline;
  }

  if (ctx->write_redirect != NULL &&
      !resin_interceptor_backend_write_arm_custom_redirect (self, ctx,
        deflector_target))
  {
    resin_code_slice_unref (ctx->trampoline_slice);
    ctx->trampoline_slice = NULL;
    return FALSE;
  }

  if (ctx->write_redirect == NULL &&
      data->redirect_code_size != data->full_redirect_size &&
      resin_arm_writer_can_branch_directly_between (aw,
        RESIN_ADDRESS (function_address),
        RESIN_ADDRESS (ctx->trampoline_slice->pc)))
  {
    if (ctx->type == RESIN_INTERCEPTOR_TYPE_FAST)
    {
      resin_arm_writer_put_ldr_reg_address (aw, ARM_REG_PC,
          RESIN_ADDRESS (ctx->replacement_function));
    }
  }
  else if (ctx->write_redirect == NULL &&
      data->redirect_code_size != data->full_redirect_size)
  {
    ResinAddressSpec caller;
    gpointer return_address;
    gboolean dedicated;

    caller.near_address = function_address + data->redirect_code_size + 4;
    caller.max_distance = RESIN_ARM_B_MAX_DISTANCE;

    return_address = function_address + data->redirect_code_size;

    dedicated = TRUE;

    ctx->trampoline_deflector = resin_code_allocator_alloc_deflector (
        self->allocator, &caller, return_address, deflector_target, dedicated);
    if (ctx->trampoline_deflector == NULL)
    {
      resin_code_slice_unref (ctx->trampoline_slice);
      ctx->trampoline_slice = NULL;
      return FALSE;
    }
  }

  if (ctx->type != RESIN_INTERCEPTOR_TYPE_FAST)
  {
    resin_emit_arm_push_cpu_context_high_part (aw);
    resin_arm_writer_put_ldr_reg_address (aw, ARM_REG_R6, RESIN_ADDRESS (ctx));
    resin_arm_writer_put_ldr_reg_address (aw, ARM_REG_PC,
        RESIN_ADDRESS (self->enter_thunk_arm));

    ctx->on_leave_trampoline =
        ctx->trampoline_slice->pc + resin_arm_writer_offset (aw);

    resin_emit_arm_push_cpu_context_high_part (aw);
    resin_arm_writer_put_ldr_reg_address (aw, ARM_REG_R6, RESIN_ADDRESS (ctx));
    resin_arm_writer_put_ldr_reg_address (aw, ARM_REG_PC,
        RESIN_ADDRESS (self->leave_thunk_arm));

    resin_arm_writer_flush (aw);
    g_assert (resin_arm_writer_offset (aw) <= ctx->trampoline_slice->size);
  }

  ctx->on_invoke_trampoline =
      ctx->trampoline_slice->pc + resin_arm_writer_offset (aw);

  resin_arm_relocator_reset (ar, function_address, aw);

  do
  {
    reloc_bytes = resin_arm_relocator_read_one (ar, NULL);
    if (reloc_bytes == 0)
      reloc_bytes = data->redirect_code_size;
  }
  while (reloc_bytes < data->redirect_code_size);

  resin_arm_relocator_write_all (ar);

  if (!resin_arm_relocator_eoi (ar))
  {
    resin_arm_writer_put_ldr_reg_address (aw, ARM_REG_PC,
        RESIN_ADDRESS (function_address + reloc_bytes));
  }

  resin_arm_writer_flush (aw);
  g_assert (resin_arm_writer_offset (aw) <= ctx->trampoline_slice->size);

  ctx->overwritten_prologue_len = reloc_bytes;

  return TRUE;
}

static gboolean
resin_interceptor_backend_emit_thumb_trampolines (ResinInterceptorBackend * self,
                                                ResinFunctionContext * ctx,
                                                gpointer function_address)
{
  ResinArmFunctionContextData * data = RESIN_FCDATA (ctx);
  ResinThumbWriter * tw = &self->thumb_writer;
  ResinThumbRelocator * tr = &self->thumb_relocator;
  gpointer deflector_target;
  GString * signature;
  const cs_insn * insn, * trailing_bl;
  guint reloc_bytes;
  gboolean is_branch_back_needed;
  gboolean is_eligible_for_lr_rewriting;

  resin_thumb_writer_reset (tw, ctx->trampoline_slice->data);
  tw->pc = RESIN_ADDRESS (ctx->trampoline_slice->pc);

  if (ctx->type == RESIN_INTERCEPTOR_TYPE_FAST)
  {
    deflector_target = ctx->replacement_function;
  }
  else
  {
    ctx->on_enter_trampoline =
        (guint8 *) ctx->trampoline_slice->pc + resin_thumb_writer_offset (tw) + 1;
    deflector_target = ctx->on_enter_trampoline;
  }

  if (ctx->write_redirect != NULL &&
      !resin_interceptor_backend_write_thumb_custom_redirect (self, ctx,
        deflector_target))
  {
    resin_code_slice_unref (ctx->trampoline_slice);
    ctx->trampoline_slice = NULL;
    return FALSE;
  }

  if (ctx->write_redirect == NULL &&
      data->redirect_code_size != data->full_redirect_size)
  {
    ResinAddressSpec caller;
    gpointer return_address;
    gboolean dedicated;

    caller.near_address = function_address + data->redirect_code_size;
    caller.max_distance = resin_interceptor_backend_has_thumb2 (self)
        ? RESIN_THUMB_B_MAX_DISTANCE
        : RESIN_THUMB1_BL_MAX_DISTANCE;

    return_address = function_address + data->redirect_code_size + 1;

    dedicated =
        data->redirect_code_size == RESIN_INTERCEPTOR_THUMB_TINY_REDIRECT_SIZE;

    ctx->trampoline_deflector = resin_code_allocator_alloc_deflector (
        self->allocator, &caller, return_address, deflector_target, dedicated);
    if (ctx->trampoline_deflector == NULL)
    {
      resin_code_slice_unref (ctx->trampoline_slice);
      ctx->trampoline_slice = NULL;
      return FALSE;
    }
  }

  if (ctx->type != RESIN_INTERCEPTOR_TYPE_FAST)
  {
    if (data->redirect_code_size != RESIN_INTERCEPTOR_THUMB_LINK_REDIRECT_SIZE)
    {
      resin_emit_thumb_push_cpu_context_high_part (tw);
    }

    resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_R6, RESIN_ADDRESS (ctx));
    resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_PC,
        RESIN_ADDRESS (self->enter_thunk_thumb));

    ctx->on_leave_trampoline =
        (guint8 *) ctx->trampoline_slice->pc + resin_thumb_writer_offset (tw) + 1;

    resin_emit_thumb_push_cpu_context_high_part (tw);
    resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_R6, RESIN_ADDRESS (ctx));
    resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_PC,
        RESIN_ADDRESS (self->leave_thunk_thumb));

    resin_thumb_writer_flush (tw);
    g_assert (resin_thumb_writer_offset (tw) <= ctx->trampoline_slice->size);
  }

  ctx->on_invoke_trampoline =
      (guint8 *) ctx->trampoline_slice->pc + resin_thumb_writer_offset (tw) + 1;

  resin_thumb_relocator_reset (tr, function_address, tw);

  signature = g_string_sized_new (16);

  insn = NULL;
  do
  {
    reloc_bytes = resin_thumb_relocator_read_one (tr, &insn);

    if (reloc_bytes != 0)
    {
      if (signature->len != 0)
        g_string_append_c (signature, ';');
      g_string_append (signature, insn->mnemonic);
    }
    else
    {
      reloc_bytes = data->redirect_code_size;
    }
  }
  while (reloc_bytes < data->redirect_code_size);

  /*
   * When we are hooking a function already hooked by another copy of
   * Resin, we need to be very careful when relocating BL instructions.
   * This is because the deflector trampoline looks at LR to determine
   * which hook is invoking it. So when the last of the overwritten
   * instructions is a BL, we might as well just transform it so it
   * looks just as if it had executed at its original memory location.
   */
  trailing_bl = (insn != NULL && insn->id == ARM_INS_BL &&
      insn->detail->arm.operands[0].type == ARM_OP_IMM) ? insn : NULL;

  is_branch_back_needed = !resin_thumb_relocator_eoi (tr);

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
      strcmp (signature->str, "mov;bx") == 0 ||
      g_str_has_prefix (signature->str, "push;mov;bl");

  g_string_free (signature, TRUE);

  if (is_eligible_for_lr_rewriting)
  {
    while ((insn = resin_thumb_relocator_peek_next_write_insn (tr)) != NULL)
    {
      if (insn->id == ARM_INS_MOV &&
          insn->detail->arm.operands[1].reg == ARM_REG_LR)
      {
        resin_emit_thumb_lr_translation (tw,
            insn->detail->arm.operands[0].reg);

        resin_thumb_relocator_skip_one (tr);
      }
      else
      {
        resin_thumb_relocator_write_one (tr);
      }
    }
  }
  else if (trailing_bl != NULL)
  {
    const cs_arm_op * target = &trailing_bl->detail->arm.operands[0];

    while (resin_thumb_relocator_peek_next_write_insn (tr) != trailing_bl)
      resin_thumb_relocator_write_one (tr);
    resin_thumb_relocator_skip_one (tr);

    resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_LR,
        trailing_bl->address + trailing_bl->size + 1);
    resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_PC,
        target->imm | 1);

    is_branch_back_needed = FALSE;
  }
  else
  {
    resin_thumb_relocator_write_all (tr);
  }

  if (is_branch_back_needed)
  {
    resin_thumb_writer_put_branch_address (tw,
        RESIN_ADDRESS (function_address + reloc_bytes + 1));
  }

  resin_thumb_writer_flush (tw);
  g_assert (resin_thumb_writer_offset (tw) <= ctx->trampoline_slice->size);

  ctx->overwritten_prologue_len = reloc_bytes;

  return TRUE;
}

static void
resin_emit_thumb_lr_translation (ResinThumbWriter * tw,
                               arm_reg dst_reg)
{
  const arm_reg clobbered_regs[] = {
    ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3,
    ARM_REG_R4, ARM_REG_R5, ARM_REG_R6, ARM_REG_R7,
    ARM_REG_R9, ARM_REG_R12, ARM_REG_LR,
  };
  arm_reg saved_regs[G_N_ELEMENTS (clobbered_regs)];
  guint n_saved_regs, i;
  arm_reg nzcvq_reg;

  n_saved_regs = 0;
  for (i = 0; i != G_N_ELEMENTS (clobbered_regs); i++)
  {
    arm_reg reg = clobbered_regs[i];
    if (reg != dst_reg)
      saved_regs[n_saved_regs++] = reg;
  }

  nzcvq_reg = ARM_REG_R4;
  if (nzcvq_reg == dst_reg)
    nzcvq_reg = ARM_REG_R5;

  if ((tw->cpu_features & RESIN_CPU_THUMB2) == 0)
  {
    resin_emit_thumb_lr_translation_in_arm_state (tw, saved_regs, n_saved_regs,
        nzcvq_reg, dst_reg);
    return;
  }

  resin_thumb_writer_put_push_regs_array (tw, n_saved_regs, saved_regs);
  resin_thumb_writer_put_mrs_reg_reg (tw, nzcvq_reg, ARM_SYSREG_APSR_NZCVQ);

  resin_thumb_writer_put_call_address_with_arguments (tw,
      RESIN_ADDRESS (_resin_interceptor_translate_top_return_address), 1,
      RESIN_ARG_REGISTER, ARM_REG_LR);
  resin_thumb_writer_put_mov_reg_reg (tw, dst_reg, ARM_REG_R0);

  resin_thumb_writer_put_msr_reg_reg (tw, ARM_SYSREG_APSR_NZCVQ, nzcvq_reg);
  resin_thumb_writer_put_pop_regs_array (tw, n_saved_regs, saved_regs);
}

static void
resin_emit_thumb_lr_translation_in_arm_state (ResinThumbWriter * tw,
                                            const arm_reg * saved_regs,
                                            guint n_saved_regs,
                                            arm_reg nzcvq_reg,
                                            arm_reg dst_reg)
{
  ResinArmWriter aw;
  guint16 saved_mask;
  guint i;

  saved_mask = 0;
  for (i = 0; i != n_saved_regs; i++)
  {
    ResinArmRegInfo ri;

    resin_arm_reg_describe (saved_regs[i], &ri);
    saved_mask |= 1 << ri.index;
  }

  resin_thumb_writer_commit_literals (tw);
  resin_thumb_writer_put_arm_veneer_entry (tw);

  resin_arm_writer_init (&aw, tw->code);
  aw.cpu_features = tw->cpu_features;
  aw.pc = tw->pc;

  resin_arm_writer_put_instruction (&aw,
      0xe92d0000 | saved_mask); /* push {saved_regs} */
  resin_arm_writer_put_mov_reg_cpsr (&aw, nzcvq_reg);

  resin_arm_writer_put_call_address_with_arguments (&aw,
      RESIN_ADDRESS (_resin_interceptor_translate_top_return_address), 1,
      RESIN_ARG_REGISTER, ARM_REG_LR);
  resin_arm_writer_put_mov_reg_reg (&aw, dst_reg, ARM_REG_R0);

  resin_arm_writer_put_mov_cpsr_reg (&aw, nzcvq_reg);
  resin_arm_writer_put_ldmia_reg_mask_wb (&aw, ARM_REG_SP, saved_mask);

  resin_arm_writer_commit_literals (&aw);
  resin_arm_writer_put_ldr_reg_address (&aw, ARM_REG_PC, (aw.pc + 8) | 1);
  resin_arm_writer_flush (&aw);

  resin_thumb_writer_skip (tw, resin_arm_writer_offset (&aw));
  resin_arm_writer_clear (&aw);
}

static gboolean
resin_interceptor_backend_write_arm_custom_redirect (
    ResinInterceptorBackend * self,
    ResinFunctionContext * ctx,
    gpointer target)
{
  ResinArmFunctionContextData * data = RESIN_FCDATA (ctx);
  ResinRedirectWriteResult result;
  ResinArmWriter rw;
  ResinRedirectWriteDetails details;

  resin_arm_writer_init (&rw, ctx->redirect_code);
  rw.pc = RESIN_ADDRESS (_resin_interceptor_backend_get_function_address (ctx));

  details.writer = &rw;
  details.target = target;
  details.scratch_register = ctx->scratch_register;
  details.capacity = data->available_space;

  result = ctx->write_redirect (&details, ctx->write_redirect_data);

  resin_arm_writer_flush (&rw);
  data->redirect_code_size = resin_arm_writer_offset (&rw);
  resin_arm_writer_clear (&rw);

  g_assert (data->redirect_code_size <= data->available_space);

  return result == RESIN_REDIRECT_WRITTEN;
}

static gboolean
resin_interceptor_backend_write_thumb_custom_redirect (
    ResinInterceptorBackend * self,
    ResinFunctionContext * ctx,
    gpointer target)
{
  ResinArmFunctionContextData * data = RESIN_FCDATA (ctx);
  ResinRedirectWriteResult result;
  ResinThumbWriter rw;
  ResinRedirectWriteDetails details;

  resin_thumb_writer_init (&rw, ctx->redirect_code);
  rw.pc = RESIN_ADDRESS (_resin_interceptor_backend_get_function_address (ctx));

  details.writer = &rw;
  details.target = target;
  details.scratch_register = ctx->scratch_register;
  details.capacity = data->available_space;

  result = ctx->write_redirect (&details, ctx->write_redirect_data);

  resin_thumb_writer_flush (&rw);
  data->redirect_code_size = resin_thumb_writer_offset (&rw);
  resin_thumb_writer_clear (&rw);

  g_assert (data->redirect_code_size <= data->available_space);

  return result == RESIN_REDIRECT_WRITTEN;
}

void
_resin_interceptor_backend_destroy_trampoline (ResinInterceptorBackend * self,
                                             ResinFunctionContext * ctx)
{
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
  ResinAddress function_address;
  ResinArmFunctionContextData * data = RESIN_FCDATA (ctx);

  function_address = RESIN_ADDRESS (
      _resin_interceptor_backend_get_function_address (ctx));

  if (FUNCTION_CONTEXT_ADDRESS_IS_THUMB (ctx))
  {
    ResinThumbWriter * tw = &self->thumb_writer;

    resin_thumb_writer_reset (tw, prologue);
    tw->pc = function_address;

    if (ctx->write_redirect != NULL)
    {
      resin_thumb_writer_put_bytes (tw, ctx->redirect_code,
          data->redirect_code_size);
    }
    else if (ctx->trampoline_deflector != NULL)
    {
      if (data->redirect_code_size == RESIN_INTERCEPTOR_THUMB_LINK_REDIRECT_SIZE)
      {
        resin_emit_thumb_push_cpu_context_high_part (tw);
        resin_thumb_writer_put_branch_link_address (tw,
            RESIN_ADDRESS (ctx->trampoline_deflector->trampoline));
      }
      else
      {
        g_assert (data->redirect_code_size ==
            RESIN_INTERCEPTOR_THUMB_TINY_REDIRECT_SIZE);
        resin_thumb_writer_put_b_imm (tw,
            RESIN_ADDRESS (ctx->trampoline_deflector->trampoline));
      }
    }
    else if (ctx->type == RESIN_INTERCEPTOR_TYPE_FAST)
    {
      resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_PC,
          RESIN_ADDRESS (ctx->replacement_function));
    }
    else
    {
      resin_thumb_writer_put_ldr_reg_address (tw, ARM_REG_PC,
          RESIN_ADDRESS (ctx->on_enter_trampoline));
    }

    resin_thumb_writer_flush (tw);
    g_assert (resin_thumb_writer_offset (tw) <= data->redirect_code_size);
  }
  else
  {
    ResinArmWriter * aw = &self->arm_writer;

    resin_arm_writer_reset (aw, prologue);
    aw->pc = function_address;

    if (ctx->write_redirect != NULL)
    {
      resin_arm_writer_put_bytes (aw, ctx->redirect_code,
          data->redirect_code_size);
    }
    else if (ctx->trampoline_deflector != NULL)
    {
      g_assert (data->redirect_code_size ==
          RESIN_INTERCEPTOR_ARM_TINY_REDIRECT_SIZE);
      resin_arm_writer_put_b_imm (aw,
          RESIN_ADDRESS (ctx->trampoline_deflector->trampoline));
    }
    else if (data->redirect_code_size ==
        RESIN_INTERCEPTOR_ARM_TINY_REDIRECT_SIZE)
    {
      resin_arm_writer_put_b_imm (aw, RESIN_ADDRESS (ctx->trampoline_slice->pc));
    }
    else if (ctx->type == RESIN_INTERCEPTOR_TYPE_FAST)
    {
      resin_arm_writer_put_ldr_reg_address (aw, ARM_REG_PC,
          RESIN_ADDRESS (ctx->replacement_function));
    }
    else
    {
      resin_arm_writer_put_ldr_reg_address (aw, ARM_REG_PC,
          RESIN_ADDRESS (ctx->on_enter_trampoline));
    }

    resin_arm_writer_flush (aw);
    g_assert (resin_arm_writer_offset (aw) == data->redirect_code_size);
  }
}

void
_resin_interceptor_backend_deactivate_trampoline (ResinInterceptorBackend * self,
                                                ResinFunctionContext * ctx,
                                                gpointer prologue)
{
  resin_memcpy (prologue, ctx->overwritten_prologue,
      ctx->overwritten_prologue_len);
}

gpointer
_resin_interceptor_backend_get_function_address (ResinFunctionContext * ctx)
{
  return GSIZE_TO_POINTER (
      GPOINTER_TO_SIZE (ctx->function_address) & ~((gsize) 1));
}

gpointer
_resin_interceptor_backend_resolve_redirect (ResinInterceptorBackend * self,
                                           gpointer address)
{
  gpointer target;

  if ((GPOINTER_TO_SIZE (address) & 1) == 1)
  {
    target = resin_thumb_reader_try_get_relative_jump_target (address);
  }
  else
  {
    target = resin_arm_reader_try_get_relative_jump_target (address);
    if (target == NULL)
      target = resin_arm_reader_try_get_indirect_jump_target (address);
  }

  return target;
}

gsize
_resin_interceptor_backend_detect_hook_size (gconstpointer code,
                                           csh capstone,
                                           cs_insn * insn)
{
  /* TODO: implement hook size detection */
  return 0;
}

static gboolean
resin_interceptor_backend_create_thunks (ResinInterceptorBackend * self)
{
  ResinArmWriter * aw = &self->arm_writer;
  ResinThumbWriter * tw = &self->thumb_writer;

  self->arm_thunks = resin_code_allocator_alloc_slice (self->allocator);
  if (self->arm_thunks == NULL)
    goto allocation_failed;
  resin_arm_writer_reset (aw, self->arm_thunks->data);
  aw->pc = RESIN_ADDRESS (self->arm_thunks->pc);

  self->enter_thunk_arm = self->arm_thunks->pc + resin_arm_writer_offset (aw);
  resin_emit_arm_enter_thunk (aw);

  self->leave_thunk_arm = self->arm_thunks->pc + resin_arm_writer_offset (aw);
  resin_emit_arm_leave_thunk (aw);

  resin_arm_writer_flush (aw);
  g_assert (resin_arm_writer_offset (aw) <= self->arm_thunks->size);

  if (!resin_interceptor_backend_has_thumb2 (self))
  {
    self->thumb_thunks = NULL;
    self->enter_thunk_thumb = self->enter_thunk_arm;
    self->leave_thunk_thumb = self->leave_thunk_arm;

    return TRUE;
  }

  self->thumb_thunks = resin_code_allocator_alloc_slice (self->allocator);
  if (self->thumb_thunks == NULL)
    goto allocation_failed;
  resin_thumb_writer_reset (tw, self->thumb_thunks->data);
  tw->pc = RESIN_ADDRESS (self->thumb_thunks->pc);

  self->enter_thunk_thumb =
      self->thumb_thunks->pc + resin_thumb_writer_offset (tw) + 1;
  resin_emit_thumb_enter_thunk (tw);

  self->leave_thunk_thumb =
      self->thumb_thunks->pc + resin_thumb_writer_offset (tw) + 1;
  resin_emit_thumb_leave_thunk (tw);

  resin_thumb_writer_flush (tw);
  g_assert (resin_thumb_writer_offset (tw) <= self->thumb_thunks->size);

  return TRUE;

allocation_failed:
  {
    g_clear_pointer (&self->arm_thunks, resin_code_slice_unref);
    return FALSE;
  }
}

static void
resin_interceptor_backend_destroy_thunks (ResinInterceptorBackend * self)
{
  resin_code_slice_unref (self->thumb_thunks);
  resin_code_slice_unref (self->arm_thunks);
}

static void
resin_emit_arm_enter_thunk (ResinArmWriter * aw)
{
  resin_emit_arm_prolog (aw);

  resin_arm_writer_put_add_reg_reg_imm (aw, ARM_REG_R1, ARM_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT);
  resin_arm_writer_put_sub_reg_reg_imm (aw, ARM_REG_R2, ARM_REG_R4, 4);
  resin_arm_writer_put_add_reg_reg_imm (aw, ARM_REG_R3, ARM_REG_SP,
      RESIN_FRAME_OFFSET_NEXT_HOP);

  resin_arm_writer_put_call_address_with_arguments (aw,
      RESIN_ADDRESS (_resin_function_context_begin_invocation), 4,
      RESIN_ARG_REGISTER, ARM_REG_R6,
      RESIN_ARG_REGISTER, ARM_REG_R1,
      RESIN_ARG_REGISTER, ARM_REG_R2,
      RESIN_ARG_REGISTER, ARM_REG_R3);

  resin_emit_arm_epilog (aw);
}

static void
resin_emit_thumb_enter_thunk (ResinThumbWriter * tw)
{
  resin_emit_thumb_prolog (tw);

  resin_thumb_writer_put_add_reg_reg_imm (tw, ARM_REG_R1, ARM_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT);
  resin_thumb_writer_put_sub_reg_reg_imm (tw, ARM_REG_R2, ARM_REG_R4, 4);
  resin_thumb_writer_put_add_reg_reg_imm (tw, ARM_REG_R3, ARM_REG_SP,
      RESIN_FRAME_OFFSET_NEXT_HOP);

  resin_thumb_writer_put_call_address_with_arguments (tw,
      RESIN_ADDRESS (_resin_function_context_begin_invocation), 4,
      RESIN_ARG_REGISTER, ARM_REG_R6,
      RESIN_ARG_REGISTER, ARM_REG_R1,
      RESIN_ARG_REGISTER, ARM_REG_R2,
      RESIN_ARG_REGISTER, ARM_REG_R3);

  resin_emit_thumb_epilog (tw);
}

static void
resin_emit_arm_leave_thunk (ResinArmWriter * aw)
{
  resin_emit_arm_prolog (aw);

  resin_arm_writer_put_add_reg_reg_imm (aw, ARM_REG_R1, ARM_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT);
  resin_arm_writer_put_add_reg_reg_imm (aw, ARM_REG_R2, ARM_REG_SP,
      RESIN_FRAME_OFFSET_NEXT_HOP);

  resin_arm_writer_put_call_address_with_arguments (aw,
      RESIN_ADDRESS (_resin_function_context_end_invocation), 3,
      RESIN_ARG_REGISTER, ARM_REG_R6,
      RESIN_ARG_REGISTER, ARM_REG_R1,
      RESIN_ARG_REGISTER, ARM_REG_R2);

  resin_emit_arm_epilog (aw);
}

static void
resin_emit_thumb_leave_thunk (ResinThumbWriter * tw)
{
  resin_emit_thumb_prolog (tw);

  resin_thumb_writer_put_add_reg_reg_imm (tw, ARM_REG_R1, ARM_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT);
  resin_thumb_writer_put_add_reg_reg_imm (tw, ARM_REG_R2, ARM_REG_SP,
      RESIN_FRAME_OFFSET_NEXT_HOP);

  resin_thumb_writer_put_call_address_with_arguments (tw,
      RESIN_ADDRESS (_resin_function_context_end_invocation), 3,
      RESIN_ARG_REGISTER, ARM_REG_R6,
      RESIN_ARG_REGISTER, ARM_REG_R1,
      RESIN_ARG_REGISTER, ARM_REG_R2);

  resin_emit_thumb_epilog (tw);
}

static void
resin_emit_arm_push_cpu_context_high_part (ResinArmWriter * aw)
{
  resin_arm_writer_put_push_regs (aw, 9,
      ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R6, ARM_REG_R7, ARM_REG_LR);
}

static void
resin_emit_thumb_push_cpu_context_high_part (ResinThumbWriter * tw)
{
  resin_thumb_writer_put_push_regs (tw, 9,
      ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R6, ARM_REG_R7, ARM_REG_LR);
}

static void
resin_emit_arm_prolog (ResinArmWriter * aw)
{
  ResinCpuFeatures cpu_features;

  /*
   * Set up our stack frame:
   *
   * [cpu_context] <-- high part already pushed
   * [padding]
   * [next_hop]
   */

  resin_arm_writer_put_mov_reg_cpsr (aw, ARM_REG_R5);
  resin_arm_writer_put_add_reg_reg_imm (aw, ARM_REG_R4, ARM_REG_SP, 9 * 4);

  /* Store vector registers + padding */
  cpu_features = resin_query_cpu_features ();

  if ((cpu_features & RESIN_CPU_VFP2) != 0)
  {
    if ((cpu_features & RESIN_CPU_VFPD32) != 0)
    {
      resin_arm_writer_put_sub_reg_u16 (aw, ARM_REG_SP, 4);
      resin_arm_writer_put_vpush_range (aw, ARM_REG_Q8, ARM_REG_Q15);
    }
    else
    {
      resin_arm_writer_put_sub_reg_u16 (aw, ARM_REG_SP,
          (8 * sizeof (ResinArmVectorReg)) + 4);
    }

    resin_arm_writer_put_vpush_range (aw, ARM_REG_Q0, ARM_REG_Q7);
  }
  else
  {
    resin_arm_writer_put_sub_reg_u16 (aw, ARM_REG_SP,
        (16 * sizeof (ResinArmVectorReg)) + 4);
  }

  /* Store SP, CPSR, followed by R8-R12 */
  resin_arm_writer_put_push_regs (aw, 7,
      ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11, ARM_REG_R12);

  /* Reserve space for next_hop, padding, and the PC placeholder */
  resin_arm_writer_put_sub_reg_u16 (aw, ARM_REG_SP, 3 * 4);
}

static void
resin_emit_thumb_prolog (ResinThumbWriter * tw)
{
  ResinCpuFeatures cpu_features;

  resin_thumb_writer_put_mov_reg_cpsr (tw, ARM_REG_R5);
  resin_thumb_writer_put_add_reg_reg_imm (tw, ARM_REG_R4, ARM_REG_SP, 9 * 4);

  cpu_features = resin_query_cpu_features ();

  if ((cpu_features & RESIN_CPU_VFP2) != 0)
  {
    if ((cpu_features & RESIN_CPU_VFPD32) != 0)
    {
      resin_thumb_writer_put_sub_reg_imm (tw, ARM_REG_SP, 4);
      resin_thumb_writer_put_vpush_range (tw, ARM_REG_Q8, ARM_REG_Q15);
    }
    else
    {
      resin_thumb_writer_put_sub_reg_imm (tw, ARM_REG_SP,
          (8 * sizeof (ResinArmVectorReg)) + 4);
    }

    resin_thumb_writer_put_vpush_range (tw, ARM_REG_Q0, ARM_REG_Q7);
  }
  else
  {
    resin_thumb_writer_put_sub_reg_imm (tw, ARM_REG_SP,
        (16 * sizeof (ResinArmVectorReg)) + 4);
  }

  resin_thumb_writer_put_push_regs (tw, 7,
      ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11, ARM_REG_R12);

  resin_thumb_writer_put_sub_reg_imm (tw, ARM_REG_SP, 3 * 4);
}

static void
resin_emit_arm_epilog (ResinArmWriter * aw)
{
  ResinCpuFeatures cpu_features;

  /* Restore LR */
  resin_arm_writer_put_sub_reg_reg_imm (aw, ARM_REG_R0, ARM_REG_R4, 4);
  resin_arm_writer_put_ldr_reg_reg (aw, ARM_REG_LR, ARM_REG_R0);

  /* Replace LR with next_hop so we can pop it straight into PC */
  resin_arm_writer_put_ldr_reg_reg_offset (aw, ARM_REG_R1, ARM_REG_SP,
      RESIN_FRAME_OFFSET_NEXT_HOP);
  resin_arm_writer_put_str_reg_reg (aw, ARM_REG_R1, ARM_REG_R0);

  resin_arm_writer_put_ldr_reg_reg_offset (aw, ARM_REG_R5, ARM_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT + G_STRUCT_OFFSET (ResinCpuContext, cpsr));

  /* Skip [next_hop, padding] and [PC, SP, and CPSR] */
  resin_arm_writer_put_add_reg_u16 (aw, ARM_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT + (3 * 4));

  resin_arm_writer_put_pop_regs (aw, 5,
      ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11, ARM_REG_R12);

  cpu_features = resin_query_cpu_features ();

  if ((cpu_features & RESIN_CPU_VFP2) != 0)
  {
    resin_arm_writer_put_vpop_range (aw, ARM_REG_Q0, ARM_REG_Q7);

    if ((cpu_features & RESIN_CPU_VFPD32) != 0)
    {
      resin_arm_writer_put_vpop_range (aw, ARM_REG_Q8, ARM_REG_Q15);
      resin_arm_writer_put_add_reg_u16 (aw, ARM_REG_SP, 4);
    }
    else
    {
      resin_arm_writer_put_add_reg_u16 (aw, ARM_REG_SP,
          (8 * sizeof (ResinArmVectorReg)) + 4);
    }
  }
  else
  {
    resin_arm_writer_put_add_reg_u16 (aw, ARM_REG_SP,
        (16 * sizeof (ResinArmVectorReg)) + 4);
  }

  resin_arm_writer_put_mov_cpsr_reg (aw, ARM_REG_R5);

  resin_arm_writer_put_pop_regs (aw, 9,
      ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R6, ARM_REG_R7, ARM_REG_PC);
}

static void
resin_emit_thumb_epilog (ResinThumbWriter * tw)
{
  ResinCpuFeatures cpu_features;

  resin_thumb_writer_put_sub_reg_reg_imm (tw, ARM_REG_R0, ARM_REG_R4, 4);
  resin_thumb_writer_put_ldr_reg_reg (tw, ARM_REG_R1, ARM_REG_R0);
  resin_thumb_writer_put_mov_reg_reg (tw, ARM_REG_LR, ARM_REG_R1);

  resin_thumb_writer_put_ldr_reg_reg_offset (tw, ARM_REG_R1, ARM_REG_SP,
      RESIN_FRAME_OFFSET_NEXT_HOP);
  resin_thumb_writer_put_str_reg_reg (tw, ARM_REG_R1, ARM_REG_R0);

  resin_thumb_writer_put_ldr_reg_reg_offset (tw, ARM_REG_R5, ARM_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT + G_STRUCT_OFFSET (ResinCpuContext, cpsr));

  resin_thumb_writer_put_add_reg_imm (tw, ARM_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT + (3 * 4));

  resin_thumb_writer_put_pop_regs (tw, 5,
      ARM_REG_R8, ARM_REG_R9, ARM_REG_R10, ARM_REG_R11, ARM_REG_R12);

  cpu_features = resin_query_cpu_features ();

  if ((cpu_features & RESIN_CPU_VFP2) != 0)
  {
    resin_thumb_writer_put_vpop_range (tw, ARM_REG_Q0, ARM_REG_Q7);

    if ((cpu_features & RESIN_CPU_VFPD32) != 0)
    {
      resin_thumb_writer_put_vpop_range (tw, ARM_REG_Q8, ARM_REG_Q15);
      resin_thumb_writer_put_add_reg_imm (tw, ARM_REG_SP, 4);
    }
    else
    {
      resin_thumb_writer_put_add_reg_imm (tw, ARM_REG_SP,
          (8 * sizeof (ResinArmVectorReg)) + 4);
    }
  }
  else
  {
    resin_thumb_writer_put_add_reg_imm (tw, ARM_REG_SP,
        (16 * sizeof (ResinArmVectorReg)) + 4);
  }

  resin_thumb_writer_put_mov_cpsr_reg (tw, ARM_REG_R5);

  resin_thumb_writer_put_pop_regs (tw, 9,
      ARM_REG_R0, ARM_REG_R1, ARM_REG_R2,
      ARM_REG_R3, ARM_REG_R4, ARM_REG_R5,
      ARM_REG_R6, ARM_REG_R7, ARM_REG_PC);
}
