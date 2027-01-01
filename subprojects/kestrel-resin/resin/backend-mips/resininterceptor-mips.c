/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2025 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resininterceptor-priv.h"

#include "resinmipsreader.h"
#include "resinmipsrelocator.h"
#include "resinmipswriter.h"
#include "resinlibc.h"
#include "resinmemory.h"

#include <string.h>
#include <unistd.h>

/*
 * This constant represents the size of the hook assembly sequence which
 * is to be written over the prologue of the intercepted function. This
 * is a minimalist stub which simply vectors to the larger trampoline which
 * stores the CPU context and transitions to C code passing the necessary
 * landmarks.
 *
 * On MIPS64, whilst data access can be 64 bits wide, the instruction stream
 * is only 32 bits. With fixed width 32-bit instructions, it is only possible
 * to load 16 bit immediate values at a time. Hence loading a 64-bit immediate
 * value takes rather more instructions.
 */
#if GLIB_SIZEOF_VOID_P == 8
# define RESIN_HOOK_SIZE 28
#else
# define RESIN_HOOK_SIZE 16
#endif

#define RESIN_FRAME_OFFSET_CPU_CONTEXT 0
#define RESIN_FRAME_OFFSET_NEXT_HOP \
    (RESIN_FRAME_OFFSET_CPU_CONTEXT + sizeof (ResinCpuContext))

#define RESIN_FCDATA(context) \
    ((ResinMipsFunctionContextData *) (context)->backend_data.storage)

typedef struct _ResinMipsFunctionContextData ResinMipsFunctionContextData;

struct _ResinInterceptorBackend
{
  ResinCodeAllocator * allocator;

  ResinMipsWriter writer;
  ResinMipsRelocator relocator;

  ResinCodeSlice * enter_thunk;
  ResinCodeSlice * leave_thunk;
};

struct _ResinMipsFunctionContextData
{
  guint redirect_code_size;
  mips_reg scratch_reg;
  guint available_space;
};

G_STATIC_ASSERT (sizeof (ResinMipsFunctionContextData)
    <= sizeof (ResinFunctionContextBackendData));

static gboolean resin_interceptor_backend_write_custom_redirect (
    ResinInterceptorBackend * self, ResinFunctionContext * ctx, gpointer target);
static gboolean resin_interceptor_backend_create_thunks (
    ResinInterceptorBackend * self);
static void resin_interceptor_backend_destroy_thunks (
    ResinInterceptorBackend * self);

static void resin_emit_enter_thunk (ResinMipsWriter * aw);
static void resin_emit_leave_thunk (ResinMipsWriter * aw);

static void resin_emit_prolog (ResinMipsWriter * aw);
static void resin_emit_epilog (ResinMipsWriter * aw);

ResinInterceptorBackend *
_resin_interceptor_backend_create (GRecMutex * mutex,
                                 ResinCodeAllocator * allocator)
{
  ResinInterceptorBackend * backend;

  backend = g_slice_new (ResinInterceptorBackend);
  backend->allocator = allocator;

  resin_mips_writer_init (&backend->writer, NULL);
  resin_mips_relocator_init (&backend->relocator, NULL, &backend->writer);

  if (!resin_interceptor_backend_create_thunks (backend))
    goto thunk_allocation_failed;

  return backend;

thunk_allocation_failed:
  {
    resin_mips_relocator_clear (&backend->relocator);
    resin_mips_writer_clear (&backend->writer);
    g_slice_free (ResinInterceptorBackend, backend);
    return NULL;
  }
}

void
_resin_interceptor_backend_destroy (ResinInterceptorBackend * backend)
{
  resin_interceptor_backend_destroy_thunks (backend);

  resin_mips_relocator_clear (&backend->relocator);
  resin_mips_writer_clear (&backend->writer);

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
                                            gboolean * need_deflector,
                                            ResinInstrumentationError * error)
{
  ResinMipsFunctionContextData * data = RESIN_FCDATA (ctx);
  gpointer function_address = ctx->function_address;
  ResinRelocationScenario scenario =
      (ctx->scenario == RESIN_INTERCEPTOR_SCENARIO_OFFLINE)
      ? RESIN_SCENARIO_OFFLINE
      : RESIN_SCENARIO_ONLINE;
  guint redirect_limit;

  *need_deflector = FALSE;

  data->scratch_reg = ctx->scratch_register;

  if (ctx->write_redirect != NULL)
  {
    guint scan_bytes;

    scan_bytes = (ctx->redirect_space_hint != 0)
        ? ctx->redirect_space_hint
        : RESIN_INTERCEPTOR_MAX_REDIRECT_SIZE;
    resin_mips_relocator_can_relocate (function_address, scan_bytes, scenario,
        ctx->relocation_policy, &data->available_space, &data->scratch_reg);
    if (ctx->redirect_space_hint != 0 &&
        data->available_space > ctx->redirect_space_hint)
      data->available_space = ctx->redirect_space_hint;
    if (data->available_space == 0)
    {
      *error = RESIN_INSTRUMENTATION_ERROR_INVALID_INSTRUCTION;
      return FALSE;
    }

    if (data->scratch_reg == MIPS_REG_INVALID)
    {
      data->scratch_reg = (ctx->scratch_register != MIPS_REG_INVALID)
          ? ctx->scratch_register
          : MIPS_REG_AT;
    }

    data->redirect_code_size = RESIN_HOOK_SIZE;
    ctx->trampoline_slice = resin_code_allocator_alloc_slice (self->allocator);
    if (ctx->trampoline_slice == NULL)
      goto policy_violation;
    ctx->redirect_code = g_malloc (data->available_space);

    return TRUE;
  }

  if (resin_mips_relocator_can_relocate (function_address, RESIN_HOOK_SIZE,
      scenario, ctx->relocation_policy, &redirect_limit, &data->scratch_reg))
  {
    data->redirect_code_size = RESIN_HOOK_SIZE;

    ctx->trampoline_slice = resin_code_allocator_alloc_slice (self->allocator);
  }
  else if (force)
  {
    data->redirect_code_size = RESIN_HOOK_SIZE;

    ctx->trampoline_slice = resin_code_allocator_alloc_slice (self->allocator);
    if (ctx->trampoline_slice == NULL)
      goto policy_violation;

    if (data->scratch_reg == MIPS_REG_INVALID)
    {
      data->scratch_reg = (ctx->scratch_register != MIPS_REG_INVALID)
          ? ctx->scratch_register
          : MIPS_REG_AT;
    }

    return TRUE;
  }
  else
  {
    ResinAddressSpec spec;
    gsize alignment;

    if (redirect_limit >= 8)
    {
      data->redirect_code_size = 8;

      spec.near_address = function_address;
      spec.max_distance = RESIN_MIPS_J_MAX_DISTANCE;
      alignment = 0;
    }
    else
    {
      *error = (redirect_limit == 0)
          ? RESIN_INSTRUMENTATION_ERROR_INVALID_INSTRUCTION
          : RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE;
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

  if (data->scratch_reg == MIPS_REG_INVALID)
  {
    if (!force)
    {
      *error = RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE;
      return FALSE;
    }

    data->scratch_reg = (ctx->scratch_register != MIPS_REG_INVALID)
        ? ctx->scratch_register
        : MIPS_REG_AT;
  }

  return TRUE;

policy_violation:
  {
    *error = RESIN_INSTRUMENTATION_ERROR_POLICY_VIOLATION;
    return FALSE;
  }
}

gboolean
_resin_interceptor_backend_create_trampoline (ResinInterceptorBackend * self,
                                            ResinFunctionContext * ctx,
                                            gboolean force,
                                            ResinInstrumentationError * error)
{
  ResinMipsWriter * cw = &self->writer;
  ResinMipsRelocator * rl = &self->relocator;
  gpointer function_address = ctx->function_address;
  ResinMipsFunctionContextData * data = RESIN_FCDATA (ctx);
  gboolean need_deflector;
  guint reloc_bytes;

  if (!resin_interceptor_backend_prepare_trampoline (self, ctx, force,
        &need_deflector, error))
    return FALSE;

  resin_mips_writer_reset (cw, ctx->trampoline_slice->data);
  cw->pc = RESIN_ADDRESS (ctx->trampoline_slice->pc);

  ctx->on_enter_trampoline =
      ctx->trampoline_slice->pc + resin_mips_writer_offset (cw);

  if (need_deflector)
  {
    /* TODO: implement deflector behavior */
    g_assert_not_reached ();
  }

  /* TODO: save $t0 on the stack? */

#if GLIB_SIZEOF_VOID_P == 8
  /*
   * On MIPS64 the calling convention is that 8 arguments are passed in
   * registers. The additional registers used for these arguments are a4-a7,
   * these replace the registers t0-t3 used in MIPS32. Hence t4 is now our first
   * available register, otherwise we will start clobbering function parameters.
   */
  resin_mips_writer_put_la_reg_address (cw, MIPS_REG_T4, RESIN_ADDRESS (ctx));
#else
  resin_mips_writer_put_la_reg_address (cw, MIPS_REG_T0, RESIN_ADDRESS (ctx));
#endif
  resin_mips_writer_put_la_reg_address (cw, MIPS_REG_AT,
      RESIN_ADDRESS (self->enter_thunk->pc));
  resin_mips_writer_put_jr_reg (cw, MIPS_REG_AT);

  ctx->on_leave_trampoline =
      ctx->trampoline_slice->pc + resin_mips_writer_offset (cw);

  /* TODO: save $t0 on the stack? */
#if GLIB_SIZEOF_VOID_P == 8
  /* See earlier comment on clobbered registers. */
  resin_mips_writer_put_la_reg_address (cw, MIPS_REG_T4, RESIN_ADDRESS (ctx));
#else
  resin_mips_writer_put_la_reg_address (cw, MIPS_REG_T0, RESIN_ADDRESS (ctx));
#endif
  resin_mips_writer_put_la_reg_address (cw, MIPS_REG_AT,
      RESIN_ADDRESS (self->leave_thunk->pc));
  resin_mips_writer_put_jr_reg (cw, MIPS_REG_AT);

  resin_mips_writer_flush (cw);
  g_assert (resin_mips_writer_offset (cw) <= ctx->trampoline_slice->size);

  ctx->on_invoke_trampoline =
      ctx->trampoline_slice->pc + resin_mips_writer_offset (cw);

  /* Fix t9 to point to the original function address */
  resin_mips_writer_put_la_reg_address (cw, MIPS_REG_T9,
      RESIN_ADDRESS (function_address));

  if (ctx->write_redirect != NULL &&
      !resin_interceptor_backend_write_custom_redirect (self, ctx,
        ctx->on_enter_trampoline))
  {
    *error = RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE;
    resin_code_slice_unref (ctx->trampoline_slice);
    ctx->trampoline_slice = NULL;
    return FALSE;
  }

  resin_mips_relocator_reset (rl, function_address, cw);

  do
  {
    reloc_bytes = resin_mips_relocator_read_one (rl, NULL);
    if (reloc_bytes == 0)
      reloc_bytes = data->redirect_code_size;
  }
  while (reloc_bytes < data->redirect_code_size || rl->delay_slot_pending);

  resin_mips_relocator_write_all (rl);

  if (!rl->eoi)
  {
    ResinAddress resume_at;

    resume_at = RESIN_ADDRESS (function_address) + reloc_bytes;
    resin_mips_writer_put_la_reg_address (cw, data->scratch_reg, resume_at);
    resin_mips_writer_put_jr_reg (cw, data->scratch_reg);
  }

  resin_mips_writer_flush (cw);
  g_assert (resin_mips_writer_offset (cw) <= ctx->trampoline_slice->size);

  ctx->overwritten_prologue_len = reloc_bytes;
  ctx->overwritten_prologue = g_malloc (reloc_bytes);
  resin_memcpy (ctx->overwritten_prologue, function_address, reloc_bytes);

  return TRUE;
}

static gboolean
resin_interceptor_backend_write_custom_redirect (ResinInterceptorBackend * self,
                                               ResinFunctionContext * ctx,
                                               gpointer target)
{
  ResinMipsFunctionContextData * data = RESIN_FCDATA (ctx);
  ResinRedirectWriteResult result;
  ResinMipsWriter rw;
  ResinRedirectWriteDetails details;

  resin_mips_writer_init (&rw, ctx->redirect_code);
  rw.pc = RESIN_ADDRESS (ctx->function_address);

  details.writer = &rw;
  details.target = target;
  details.scratch_register = data->scratch_reg;
  details.capacity = data->available_space;

  result = ctx->write_redirect (&details, ctx->write_redirect_data);

  resin_mips_writer_flush (&rw);
  data->redirect_code_size = resin_mips_writer_offset (&rw);
  resin_mips_writer_clear (&rw);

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
  ResinMipsWriter * cw = &self->writer;
  ResinMipsFunctionContextData * data = RESIN_FCDATA (ctx);
  ResinAddress on_enter = RESIN_ADDRESS (ctx->on_enter_trampoline);

  resin_mips_writer_reset (cw, prologue);
  cw->pc = RESIN_ADDRESS (ctx->function_address);

  if (ctx->write_redirect != NULL)
  {
    resin_mips_writer_put_bytes (cw, ctx->redirect_code,
        data->redirect_code_size);
  }
  else if (ctx->trampoline_deflector != NULL)
  {
    /* TODO: implement branch to deflector */
    g_assert_not_reached ();
  }
  else
  {
    switch (data->redirect_code_size)
    {
      case 8:
        resin_mips_writer_put_j_address (cw, on_enter);
        break;
      case RESIN_HOOK_SIZE:
#if GLIB_SIZEOF_VOID_P == 8
        /*
         * On MIPS64 loading a 64-bit immediate requires 16-bits of the
         * immediate to be loaded at a time since instructions are only 32-bits
         * wide. This results in a large number of instructions both for the
         * loading as well as logical shifting of the immediate.
         *
         * Therefore on 64-bit platforms we instead embed the immediate in the
         * code stream and read its value from there. However, we need to know
         * the address from which to load the value. Since our hook is to be
         * written over the prolog of an existing function, we can rely upon
         * this.
         *
         * MIPS has no architectural visibility of the instruction pointer.
         * That is its value cannot be read and there is no RIP-relative
         * addressing. Therefore convention is that a general purpose register
         * (T9) is set to the address of the function to be called. We can
         * therefore use this register to locate the immediate we need to load.
         * However, this mechanism only works for loading immediates for the
         * hook since if we are writing instructions to load an immediate
         * elsewhere, we don't know how far our RIP is from the start of the
         * function. However, in these cases we don't care about code size and
         * we can instead revert to the old method of shuffling 16-bits at
         * a time.
         */
        resin_mips_writer_put_prologue_trampoline (cw, MIPS_REG_AT, on_enter);
#else
        resin_mips_writer_put_la_reg_address (cw, MIPS_REG_AT, on_enter);
        resin_mips_writer_put_jr_reg (cw, MIPS_REG_AT);
#endif
        break;
      default:
        g_assert_not_reached ();
    }
  }

  resin_mips_writer_flush (cw);
  g_assert (resin_mips_writer_offset (cw) <= data->redirect_code_size);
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
  return ctx->function_address;
}

gpointer
_resin_interceptor_backend_resolve_redirect (ResinInterceptorBackend * self,
                                           gpointer address)
{
  /* TODO: implement resolve redirect */
  return NULL;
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
  ResinMipsWriter * cw = &self->writer;

  self->enter_thunk = resin_code_allocator_alloc_slice (self->allocator);
  if (self->enter_thunk == NULL)
    goto allocation_failed;
  resin_mips_writer_reset (cw, self->enter_thunk->data);
  cw->pc = RESIN_ADDRESS (self->enter_thunk->pc);
  resin_emit_enter_thunk (cw);
  resin_mips_writer_flush (cw);
  g_assert (resin_mips_writer_offset (cw) <= self->enter_thunk->size);

  self->leave_thunk = resin_code_allocator_alloc_slice (self->allocator);
  if (self->leave_thunk == NULL)
    goto allocation_failed;
  resin_mips_writer_reset (cw, self->leave_thunk->data);
  cw->pc = RESIN_ADDRESS (self->leave_thunk->pc);
  resin_emit_leave_thunk (cw);
  resin_mips_writer_flush (cw);
  g_assert (resin_mips_writer_offset (cw) <= self->leave_thunk->size);

  return TRUE;

allocation_failed:
  {
    g_clear_pointer (&self->enter_thunk, resin_code_slice_unref);
    return FALSE;
  }
}

static void
resin_interceptor_backend_destroy_thunks (ResinInterceptorBackend * self)
{
  resin_code_slice_unref (self->leave_thunk);

  resin_code_slice_unref (self->enter_thunk);
}

static void
resin_emit_enter_thunk (ResinMipsWriter * cw)
{
  resin_emit_prolog (cw);

  resin_mips_writer_put_addi_reg_reg_imm (cw, MIPS_REG_A1, MIPS_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT);
  resin_mips_writer_put_addi_reg_reg_imm (cw, MIPS_REG_A2, MIPS_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT + G_STRUCT_OFFSET (ResinCpuContext, ra));
  resin_mips_writer_put_addi_reg_reg_imm (cw, MIPS_REG_A3, MIPS_REG_SP,
      RESIN_FRAME_OFFSET_NEXT_HOP);

#if GLIB_SIZEOF_VOID_P == 8
  /* See earlier comment on clobbered registers. */
  resin_mips_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (_resin_function_context_begin_invocation), 4,
      RESIN_ARG_REGISTER, MIPS_REG_T4,
      RESIN_ARG_REGISTER, MIPS_REG_A1,  /* cpu_context */
      RESIN_ARG_REGISTER, MIPS_REG_A2,  /* return_address */
      RESIN_ARG_REGISTER, MIPS_REG_A3); /* next_hop */
#else
  resin_mips_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (_resin_function_context_begin_invocation), 4,
      RESIN_ARG_REGISTER, MIPS_REG_T0,
      RESIN_ARG_REGISTER, MIPS_REG_A1,  /* cpu_context */
      RESIN_ARG_REGISTER, MIPS_REG_A2,  /* return_address */
      RESIN_ARG_REGISTER, MIPS_REG_A3); /* next_hop */
#endif

  resin_emit_epilog (cw);
}

static void
resin_emit_leave_thunk (ResinMipsWriter * cw)
{
  resin_emit_prolog (cw);

  resin_mips_writer_put_addi_reg_reg_imm (cw, MIPS_REG_A1, MIPS_REG_SP,
      RESIN_FRAME_OFFSET_CPU_CONTEXT);
  resin_mips_writer_put_addi_reg_reg_imm (cw, MIPS_REG_A2, MIPS_REG_SP,
      RESIN_FRAME_OFFSET_NEXT_HOP);
#if GLIB_SIZEOF_VOID_P == 8
  /* See earlier comment on clobbered registers. */
  resin_mips_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (_resin_function_context_end_invocation), 3,
      RESIN_ARG_REGISTER, MIPS_REG_T4,
      RESIN_ARG_REGISTER, MIPS_REG_A1,  /* cpu_context */
      RESIN_ARG_REGISTER, MIPS_REG_A2); /* next_hop */
#else
  resin_mips_writer_put_call_address_with_arguments (cw,
      RESIN_ADDRESS (_resin_function_context_end_invocation), 3,
      RESIN_ARG_REGISTER, MIPS_REG_T0,
      RESIN_ARG_REGISTER, MIPS_REG_A1,  /* cpu_context */
      RESIN_ARG_REGISTER, MIPS_REG_A2); /* next_hop */
#endif

  resin_emit_epilog (cw);
}

static void
resin_emit_prolog (ResinMipsWriter * cw)
{
  /*
   * Set up our stack frame:
   *
   * [next_hop]
   * [cpu_context]
   */

  /* Reserve space for next_hop. */
  resin_mips_writer_put_push_reg (cw, MIPS_REG_ZERO);

  resin_mips_writer_put_push_reg (cw, MIPS_REG_K1);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_K0);

  resin_mips_writer_put_push_reg (cw, MIPS_REG_S7);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_S6);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_S5);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_S4);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_S3);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_S2);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_S1);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_S0);

  resin_mips_writer_put_push_reg (cw, MIPS_REG_T9);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_T8);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_T7);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_T6);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_T5);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_T4);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_T3);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_T2);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_T1);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_T0);

  resin_mips_writer_put_push_reg (cw, MIPS_REG_A3);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_A2);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_A1);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_A0);

  resin_mips_writer_put_push_reg (cw, MIPS_REG_V1);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_V0);

  resin_mips_writer_put_push_reg (cw, MIPS_REG_AT);

  resin_mips_writer_put_mflo_reg (cw, MIPS_REG_V0);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_V0);
  resin_mips_writer_put_mfhi_reg (cw, MIPS_REG_V0);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_V0);

  resin_mips_writer_put_push_reg (cw, MIPS_REG_RA);
  resin_mips_writer_put_push_reg (cw, MIPS_REG_FP);

  /*
   * SP
   *
   * Here we are calculating the original stack pointer (before we stored) all
   * the context above and saving it to the stack so that it can be read as part
   * of the CpuContext structure.
   */
#if GLIB_SIZEOF_VOID_P == 8
  resin_mips_writer_put_addi_reg_reg_imm (cw, MIPS_REG_V0, MIPS_REG_SP,
      8 + (30 * 8));
#else
  resin_mips_writer_put_addi_reg_reg_imm (cw, MIPS_REG_V0, MIPS_REG_SP,
      4 + (30 * 4));
#endif
  resin_mips_writer_put_push_reg (cw, MIPS_REG_V0);

  resin_mips_writer_put_push_reg (cw, MIPS_REG_GP);

  /* Dummy PC */
  resin_mips_writer_put_push_reg (cw, MIPS_REG_ZERO);
}

static void
resin_emit_epilog (ResinMipsWriter * cw)
{
  /* Dummy PC */
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_V0);

  resin_mips_writer_put_pop_reg (cw, MIPS_REG_GP);

  /* Dummy SP */
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_V0);

  resin_mips_writer_put_pop_reg (cw, MIPS_REG_FP);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_RA);

  resin_mips_writer_put_pop_reg (cw, MIPS_REG_V0);
  resin_mips_writer_put_mthi_reg (cw, MIPS_REG_V0);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_V0);
  resin_mips_writer_put_mtlo_reg (cw, MIPS_REG_V0);

  resin_mips_writer_put_pop_reg (cw, MIPS_REG_AT);

  resin_mips_writer_put_pop_reg (cw, MIPS_REG_V0);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_V1);

  resin_mips_writer_put_pop_reg (cw, MIPS_REG_A0);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_A1);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_A2);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_A3);

  resin_mips_writer_put_pop_reg (cw, MIPS_REG_T0);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_T1);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_T2);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_T3);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_T4);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_T5);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_T6);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_T7);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_T8);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_T9);

  resin_mips_writer_put_pop_reg (cw, MIPS_REG_S0);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_S1);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_S2);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_S3);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_S4);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_S5);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_S6);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_S7);

  resin_mips_writer_put_pop_reg (cw, MIPS_REG_K0);
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_K1);

  /*
   * Pop and jump to the next_hop.
   *
   * This needs to be via t9 so that PIC code works.
   */
  resin_mips_writer_put_pop_reg (cw, MIPS_REG_T9);
  resin_mips_writer_put_jr_reg (cw, MIPS_REG_T9);
}
