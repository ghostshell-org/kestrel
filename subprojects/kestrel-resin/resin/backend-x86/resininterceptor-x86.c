/*
 * Copyright (C) 2008-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2008 Christian Berentsen <jc.berentsen@gmail.com>
 * Copyright (C) 2024 Yannis Juglaret <yjuglaret@mozilla.com>
 * Copyright (C) 2025 Francesco Tamagni <mrmacete@protonmail.ch>
 * Copyright (C) 2026 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2026 Andrew Stucki <astucki@gitlab.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resininterceptor-priv.h"

#include "resinlibc.h"
#include "resinmemory.h"
#include "resinsysinternals.h"
#include "resinx86reader.h"
#include "resinx86relocator.h"

#include <string.h>

#define RESIN_INTERCEPTOR_FULL_REDIRECT_SIZE  16
#define RESIN_INTERCEPTOR_NEAR_REDIRECT_SIZE  5
#define RESIN_X86_JMP_MAX_DISTANCE            (G_MAXINT32 - 16384)

#define RESIN_FRAME_OFFSET_CPU_CONTEXT 0
#define RESIN_FRAME_OFFSET_CPU_FLAGS \
    (RESIN_FRAME_OFFSET_CPU_CONTEXT + sizeof (ResinCpuContext))
#define RESIN_FRAME_OFFSET_NEXT_HOP \
    (RESIN_FRAME_OFFSET_CPU_FLAGS + sizeof (gpointer))
#define RESIN_FRAME_OFFSET_TOP \
    (RESIN_FRAME_OFFSET_NEXT_HOP + sizeof (gpointer))

#define RESIN_FCDATA(context) \
    ((ResinX86FunctionContextData *) (context)->backend_data.storage)

typedef struct _ResinX86FunctionContextData ResinX86FunctionContextData;

struct _ResinInterceptorBackend
{
  ResinCodeAllocator * allocator;

  ResinX86Writer writer;
  ResinX86Relocator relocator;

  ResinCodeSlice * enter_thunk;
  ResinCodeSlice * leave_thunk;
};

struct _ResinX86FunctionContextData
{
  gpointer hook_address;
  guint redirect_code_size;
  gpointer push_to_shadow_stack;
  guint available_space;
};

G_STATIC_ASSERT (sizeof (ResinX86FunctionContextData)
    <= sizeof (ResinFunctionContextBackendData));

static gpointer resin_skip_ibt_landing_pad (gpointer address);
static gboolean resin_interceptor_backend_write_custom_redirect (
    ResinInterceptorBackend * self, ResinFunctionContext * ctx, gpointer target);
#if defined (HAVE_LINUX) && GLIB_SIZEOF_VOID_P == 8
static gboolean resin_is_syscall_patched_by_gvisor (gpointer address);
#endif
static gboolean resin_interceptor_backend_create_thunks (
    ResinInterceptorBackend * self);
static void resin_interceptor_backend_destroy_thunks (
    ResinInterceptorBackend * self);

static void resin_emit_enter_thunk (ResinX86Writer * cw, ResinAddress base_pc);
static void resin_emit_leave_thunk (ResinX86Writer * cw);

static void resin_emit_ibt_landing_pad (ResinX86Writer * cw);
static void resin_emit_prolog (ResinX86Writer * cw, gssize stack_displacement);
static void resin_emit_epilog (ResinX86Writer * cw, ResinPointCut point_cut);

ResinInterceptorBackend *
_resin_interceptor_backend_create (GRecMutex * mutex,
                                 ResinCodeAllocator * allocator)
{
  ResinInterceptorBackend * backend;

  backend = g_slice_new (ResinInterceptorBackend);
  backend->allocator = allocator;

  resin_x86_writer_init (&backend->writer, NULL);
  resin_x86_relocator_init (&backend->relocator, NULL, &backend->writer);

  if (!resin_interceptor_backend_create_thunks (backend))
    goto thunk_allocation_failed;

  return backend;

thunk_allocation_failed:
  {
    resin_x86_relocator_clear (&backend->relocator);
    resin_x86_writer_clear (&backend->writer);
    g_slice_free (ResinInterceptorBackend, backend);
    return NULL;
  }
}

void
_resin_interceptor_backend_destroy (ResinInterceptorBackend * backend)
{
  resin_interceptor_backend_destroy_thunks (backend);

  resin_x86_relocator_clear (&backend->relocator);
  resin_x86_writer_clear (&backend->writer);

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
  ResinX86FunctionContextData * data = RESIN_FCDATA (ctx);
  guint relocatable = 0;
  ResinRelocationScenario scenario =
      (ctx->scenario == RESIN_INTERCEPTOR_SCENARIO_OFFLINE)
      ? RESIN_SCENARIO_OFFLINE
      : RESIN_SCENARIO_ONLINE;

  data->hook_address = resin_skip_ibt_landing_pad (ctx->function_address);

#if GLIB_SIZEOF_VOID_P == 4
  data->redirect_code_size = RESIN_INTERCEPTOR_NEAR_REDIRECT_SIZE;

  ctx->trampoline_slice = resin_code_allocator_alloc_slice (self->allocator);
  if (ctx->trampoline_slice == NULL)
    goto policy_violation;
#else
  ResinAddressSpec spec;
  gsize default_alignment = 0;

  spec.near_address = _resin_interceptor_backend_get_function_address (ctx);
  spec.max_distance = RESIN_X86_JMP_MAX_DISTANCE;

  /*
   * When creating a fast interceptor, we won't be vectoring from the target
   * function to the trampoline slice, we will instead be re-directing direct to
   * the target replacement function and therefore must consider the worst case
   * scenario of a JMP with RIP-relative immediate embedded in the code stream.
   * We will still use the trampoline slice for writing the trampoline for the
   * original function in the event that the patched function wishes to call the
   * original. Thus it isn't important where the trampoline slice is located.
   *
   * When creating a normal interceptor, the patch to the target function
   * re-directs first to the on_enter trampoline written to the trampoline
   * slice. If we are able to allocate the slice nearby the target function,
   * then we are able to use a near rather than far jump and hence a shorter
   * op-code. This reduces the amount of the target function prologue which
   * needs to be over-written. If we cannot allocate nearby, however, we
   * just revert to assuming the worst case scenario.
   */
  if (ctx->type == RESIN_INTERCEPTOR_TYPE_DEFAULT)
  {
    ctx->trampoline_slice = resin_code_allocator_try_alloc_slice_near (
        self->allocator, &spec, default_alignment);
  }

  if (ctx->trampoline_slice == NULL)
  {
    data->redirect_code_size = RESIN_INTERCEPTOR_FULL_REDIRECT_SIZE;

    ctx->trampoline_slice = resin_code_allocator_alloc_slice (self->allocator);
    if (ctx->trampoline_slice == NULL)
      goto policy_violation;
  }
  else
  {
    data->redirect_code_size = RESIN_INTERCEPTOR_NEAR_REDIRECT_SIZE;
  }
#endif

  if (ctx->write_redirect != NULL)
  {
    guint scan_bytes;

    scan_bytes = (ctx->redirect_space_hint != 0)
        ? ctx->redirect_space_hint
        : RESIN_INTERCEPTOR_MAX_REDIRECT_SIZE;
    resin_x86_relocator_can_relocate (
        _resin_interceptor_backend_get_function_address (ctx), scan_bytes,
        scenario, &data->available_space);
    if (ctx->redirect_space_hint != 0 &&
        data->available_space > ctx->redirect_space_hint)
      data->available_space = ctx->redirect_space_hint;
    if (data->available_space == 0)
    {
      *error = RESIN_INSTRUMENTATION_ERROR_INVALID_INSTRUCTION;
      goto not_enough_space;
    }

    ctx->redirect_code = g_malloc (data->available_space);

    return TRUE;
  }

  if (!force && !resin_x86_relocator_can_relocate (
        _resin_interceptor_backend_get_function_address (ctx),
        data->redirect_code_size, scenario, &relocatable))
  {
    *error = (relocatable == 0)
        ? RESIN_INSTRUMENTATION_ERROR_INVALID_INSTRUCTION
        : RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE;
    goto not_enough_space;
  }

  return TRUE;

policy_violation:
  {
    *error = RESIN_INSTRUMENTATION_ERROR_POLICY_VIOLATION;
    return FALSE;
  }
not_enough_space:
  {
    resin_code_slice_unref (ctx->trampoline_slice);
    ctx->trampoline_slice = NULL;
    return FALSE;
  }
}

static gpointer
resin_skip_ibt_landing_pad (gpointer address)
{
  static const guint8 endbr64[] = { 0xf3, 0x0f, 0x1e, 0xfa };
  static const guint8 endbr32[] = { 0xf3, 0x0f, 0x1e, 0xfb };
  guint8 * code = address;

  if (memcmp (code, endbr64, sizeof (endbr64)) == 0 ||
      memcmp (code, endbr32, sizeof (endbr32)) == 0)
    return code + sizeof (endbr64);

  return code;
}

gboolean
_resin_interceptor_backend_create_trampoline (ResinInterceptorBackend * self,
                                            ResinFunctionContext * ctx,
                                            gboolean force,
                                            ResinInstrumentationError * error)
{
  ResinX86Writer * cw = &self->writer;
  ResinX86Relocator * rl = &self->relocator;
  ResinX86FunctionContextData * data = RESIN_FCDATA (ctx);
  ResinAddress function_ctx_ptr;
  ResinAddress after_push_to_shadow_stack;
  guint reloc_bytes;

  if (!resin_interceptor_backend_prepare_trampoline (self, ctx, force, error))
    return FALSE;

  resin_x86_writer_reset (cw, ctx->trampoline_slice->data);
  cw->pc = RESIN_ADDRESS (ctx->trampoline_slice->pc);

  if (ctx->type != RESIN_INTERCEPTOR_TYPE_FAST)
  {
    function_ctx_ptr =
        RESIN_ADDRESS (ctx->trampoline_slice->pc) + resin_x86_writer_offset (cw);
    resin_x86_writer_put_bytes (cw, (guint8 *) &ctx,
        sizeof (ResinFunctionContext *));

    ctx->on_enter_trampoline =
        (guint8 *) ctx->trampoline_slice->pc + resin_x86_writer_offset (cw);

    resin_emit_ibt_landing_pad (cw);
    resin_x86_writer_put_push_near_ptr (cw, function_ctx_ptr);
    resin_x86_writer_put_jmp_address (cw, RESIN_ADDRESS (self->enter_thunk->pc));

    if ((cw->cpu_features & RESIN_CPU_CET_SS) != 0)
    {
      /*
       * Jumping to push_to_shadow_stack will push the on_leave_trampoline
       * address onto the shadow stack, thereby making it a legit address to
       * return to. Then it will jump back through XAX.
       */

      after_push_to_shadow_stack =
          RESIN_ADDRESS (ctx->trampoline_slice->pc) + resin_x86_writer_offset (cw);

      resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSP,
          RESIN_X86_XSP, (gssize) sizeof (gpointer));

      resin_x86_writer_put_jmp_reg (cw, RESIN_X86_XAX);

      data->push_to_shadow_stack =
          (guint8 *) ctx->trampoline_slice->pc + resin_x86_writer_offset (cw);

      resin_emit_ibt_landing_pad (cw);
      resin_x86_writer_put_call_address (cw, after_push_to_shadow_stack);
    }

    ctx->on_leave_trampoline =
        (guint8 *) ctx->trampoline_slice->pc + resin_x86_writer_offset (cw);

    resin_x86_writer_put_push_near_ptr (cw, function_ctx_ptr);
    resin_x86_writer_put_jmp_address (cw, RESIN_ADDRESS (self->leave_thunk->pc));

    resin_x86_writer_flush (cw);
    g_assert (resin_x86_writer_offset (cw) <= ctx->trampoline_slice->size);
  }

  ctx->on_invoke_trampoline =
      (guint8 *) ctx->trampoline_slice->pc + resin_x86_writer_offset (cw);
  resin_emit_ibt_landing_pad (cw);
  resin_x86_relocator_reset (rl,
      _resin_interceptor_backend_get_function_address (ctx), cw);

  if (ctx->write_redirect != NULL)
  {
    gpointer redirect_target;

    redirect_target = (ctx->type == RESIN_INTERCEPTOR_TYPE_FAST)
        ? ctx->replacement_function
        : ctx->on_enter_trampoline;
    if (!resin_interceptor_backend_write_custom_redirect (self, ctx,
          redirect_target))
      goto redirect_declined;
  }

  do
  {
    reloc_bytes = resin_x86_relocator_read_one (rl, NULL);
    if (reloc_bytes == 0)
      reloc_bytes = data->redirect_code_size;
  }
  while (reloc_bytes < data->redirect_code_size);
  resin_x86_relocator_write_all (rl);

  if (!resin_x86_relocator_eoi (rl))
  {
    resin_x86_writer_put_jmp_address (cw,
        RESIN_ADDRESS (_resin_interceptor_backend_get_function_address (ctx)) +
        reloc_bytes);
  }

  resin_x86_writer_flush (cw);
  g_assert (resin_x86_writer_offset (cw) <= ctx->trampoline_slice->size);

  ctx->overwritten_prologue_len = reloc_bytes;
  ctx->overwritten_prologue = g_malloc (reloc_bytes);
  resin_memcpy (ctx->overwritten_prologue,
      _resin_interceptor_backend_get_function_address (ctx), reloc_bytes);

  return TRUE;

redirect_declined:
  {
    *error = RESIN_INSTRUMENTATION_ERROR_WRONG_SIGNATURE;
    resin_code_slice_unref (ctx->trampoline_slice);
    ctx->trampoline_slice = NULL;
    return FALSE;
  }
}

static gboolean
resin_interceptor_backend_write_custom_redirect (ResinInterceptorBackend * self,
                                               ResinFunctionContext * ctx,
                                               gpointer target)
{
  ResinX86FunctionContextData * data = RESIN_FCDATA (ctx);
  ResinRedirectWriteResult result;
  ResinX86Writer rw;
  ResinRedirectWriteDetails details;

  resin_x86_writer_init (&rw, ctx->redirect_code);
  rw.pc = RESIN_ADDRESS (_resin_interceptor_backend_get_function_address (ctx));

  details.writer = &rw;
  details.target = target;
  details.scratch_register = ctx->scratch_register;
  details.capacity = data->available_space;

  result = ctx->write_redirect (&details, ctx->write_redirect_data);

  resin_x86_writer_flush (&rw);
  data->redirect_code_size = resin_x86_writer_offset (&rw);
  resin_x86_writer_clear (&rw);

  g_assert (data->redirect_code_size <= data->available_space);

  return result == RESIN_REDIRECT_WRITTEN;
}

void
_resin_interceptor_backend_destroy_trampoline (ResinInterceptorBackend * self,
                                             ResinFunctionContext * ctx)
{
  resin_code_slice_unref (ctx->trampoline_slice);
  ctx->trampoline_slice = NULL;
}

void
_resin_interceptor_backend_activate_trampoline (ResinInterceptorBackend * self,
                                              ResinFunctionContext * ctx,
                                              gpointer prologue)
{
  ResinX86Writer * cw = &self->writer;
  ResinX86FunctionContextData * data = RESIN_FCDATA (ctx);
  guint padding;

  resin_x86_writer_reset (cw, prologue);
  cw->pc = GPOINTER_TO_SIZE (
      _resin_interceptor_backend_get_function_address (ctx));

  if (ctx->write_redirect != NULL)
  {
    resin_x86_writer_put_bytes (cw, ctx->redirect_code, data->redirect_code_size);
  }
  else if (ctx->type == RESIN_INTERCEPTOR_TYPE_FAST)
  {
    resin_x86_writer_put_jmp_address (cw,
        RESIN_ADDRESS (ctx->replacement_function));
  }
  else
  {
    resin_x86_writer_put_jmp_address (cw,
        RESIN_ADDRESS (ctx->on_enter_trampoline));
  }

  resin_x86_writer_flush (cw);
  g_assert (resin_x86_writer_offset (cw) <= data->redirect_code_size);
  g_assert (resin_x86_writer_offset (cw) <= ctx->overwritten_prologue_len);

  padding = ctx->overwritten_prologue_len - resin_x86_writer_offset (cw);
  resin_x86_writer_put_nop_padding (cw, padding);
  resin_x86_writer_flush (cw);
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
  return RESIN_FCDATA (ctx)->hook_address;
}

gpointer
_resin_interceptor_backend_resolve_redirect (ResinInterceptorBackend * self,
                                           gpointer address)
{
  gpointer target;

  target = resin_x86_reader_try_get_relative_jump_target (address);
  if (target == NULL)
    target = resin_x86_reader_try_get_indirect_jump_target (address);

#if defined (HAVE_LINUX) && GLIB_SIZEOF_VOID_P == 8
  if (target != NULL && resin_is_syscall_patched_by_gvisor (address))
    return NULL;
#endif

  return target;
}

#if defined (HAVE_LINUX) && GLIB_SIZEOF_VOID_P == 8

static gboolean
resin_is_syscall_patched_by_gvisor (gpointer address)
{
  const guint8 jmp_through_absolute_slot[] = { 0xff, 0x24, 0x25 };
  const guint8 * code = resin_skip_ibt_landing_pad (address);
  gint32 slot_address;
  gpointer * slot;

  if (memcmp (code, jmp_through_absolute_slot,
        sizeof (jmp_through_absolute_slot)) != 0)
    return FALSE;

  memcpy (&slot_address, code + sizeof (jmp_through_absolute_slot),
      sizeof (slot_address));
  slot = GSIZE_TO_POINTER (slot_address);

  return *slot == slot + 1;
}

#endif

gsize
_resin_interceptor_backend_detect_hook_size (gconstpointer code,
                                           csh capstone,
                                           cs_insn * insn)
{
  gsize hook_size;
  const uint8_t * cursor;
  size_t size;
  uint64_t addr;
  const cs_x86_op * dst;

  cursor = code;
  size = 16;
  addr = GPOINTER_TO_SIZE (cursor);

  if (!cs_disasm_iter (capstone, &cursor, &size, &addr, insn))
    return 0;
  if (insn->id != X86_INS_JMP)
    return 0;
  dst = &insn->detail->x86.operands[0];
  switch (dst->type)
  {
    case X86_OP_IMM:
      hook_size = insn->size;
      break;
    case X86_OP_MEM:
      if (dst->mem.segment == X86_REG_INVALID &&
          dst->mem.base == X86_REG_RIP &&
          dst->mem.index == X86_REG_INVALID &&
          dst->mem.scale == 1 &&
          dst->mem.disp == 2)
      {
        const gsize inline_data_size = dst->mem.disp + sizeof (gpointer);

        cursor += inline_data_size;
        addr += inline_data_size;

        hook_size = insn->size + inline_data_size;
      }
      else
      {
        return 0;
      }
      break;
    default:
      return 0;
  }

  while (cs_disasm_iter (capstone, &cursor, &size, &addr, insn) &&
      insn->id == X86_INS_NOP)
    hook_size += insn->size;

  return hook_size;
}

static gboolean
resin_interceptor_backend_create_thunks (ResinInterceptorBackend * self)
{
  ResinX86Writer * cw = &self->writer;

  self->enter_thunk = resin_code_allocator_alloc_slice (self->allocator);
  if (self->enter_thunk == NULL)
    goto allocation_failed;
  resin_x86_writer_reset (cw, self->enter_thunk->data);
  cw->pc = RESIN_ADDRESS (self->enter_thunk->pc);
  resin_emit_enter_thunk (cw, cw->pc);
  resin_x86_writer_flush (cw);
  g_assert (resin_x86_writer_offset (cw) <= self->enter_thunk->size);

  self->leave_thunk = resin_code_allocator_alloc_slice (self->allocator);
  if (self->leave_thunk == NULL)
    goto allocation_failed;
  resin_x86_writer_reset (cw, self->leave_thunk->data);
  cw->pc = RESIN_ADDRESS (self->leave_thunk->pc);
  resin_emit_leave_thunk (cw);
  resin_x86_writer_flush (cw);
  g_assert (resin_x86_writer_offset (cw) <= self->leave_thunk->size);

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
resin_emit_enter_thunk (ResinX86Writer * cw,
                      ResinAddress base_pc)
{
  const gssize return_address_stack_displacement = 0;
  const gchar * prepare_trap_on_leave = "prepare_trap_on_leave";
  ResinX86Reg function_ctx_reg = (sizeof (gpointer) == 8)
      ? RESIN_X86_R12
      : RESIN_X86_XDI;

  resin_emit_ibt_landing_pad (cw);
  resin_emit_prolog (cw, return_address_stack_displacement);

  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSI,
      RESIN_X86_XBX, RESIN_FRAME_OFFSET_CPU_CONTEXT);
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XDX,
      RESIN_X86_XBX, RESIN_FRAME_OFFSET_TOP);
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XCX,
      RESIN_X86_XBX, RESIN_FRAME_OFFSET_NEXT_HOP);
  resin_x86_writer_put_mov_reg_reg_ptr (cw, function_ctx_reg, RESIN_X86_XCX);

  resin_x86_writer_put_call_address_with_aligned_arguments (cw, RESIN_CALL_CAPI,
      RESIN_ADDRESS (_resin_function_context_begin_invocation), 4,
      RESIN_ARG_REGISTER, function_ctx_reg,
      RESIN_ARG_REGISTER, RESIN_X86_XSI,
      RESIN_ARG_REGISTER, RESIN_X86_XDX,
      RESIN_ARG_REGISTER, RESIN_X86_XCX);

  if ((cw->cpu_features & RESIN_CPU_CET_SS) != 0)
  {
    gpointer epilog;

    resin_x86_writer_put_test_reg_reg (cw, RESIN_X86_EAX, RESIN_X86_EAX);
    resin_x86_writer_put_jcc_short_label (cw, X86_INS_JNE, prepare_trap_on_leave,
        RESIN_NO_HINT);

    epilog = GSIZE_TO_POINTER (base_pc + resin_x86_writer_offset (cw));
    resin_emit_ibt_landing_pad (cw);
    resin_emit_epilog (cw, RESIN_POINT_ENTER);

    resin_x86_writer_put_label (cw, prepare_trap_on_leave);
    resin_x86_writer_put_mov_reg_address (cw, RESIN_X86_XAX, RESIN_ADDRESS (epilog));
    resin_x86_writer_put_jmp_reg_offset_ptr (cw, function_ctx_reg,
        G_STRUCT_OFFSET (ResinFunctionContext, backend_data) +
        G_STRUCT_OFFSET (ResinX86FunctionContextData, push_to_shadow_stack));
  }
  else
  {
    resin_emit_epilog (cw, RESIN_POINT_ENTER);
  }
}

static void
resin_emit_leave_thunk (ResinX86Writer * cw)
{
  const gssize next_hop_stack_displacement = -((gssize) sizeof (gpointer));

  resin_emit_ibt_landing_pad (cw);
  resin_emit_prolog (cw, next_hop_stack_displacement);

  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSI,
      RESIN_X86_XBX, RESIN_FRAME_OFFSET_CPU_CONTEXT);
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XDX,
      RESIN_X86_XBX, RESIN_FRAME_OFFSET_NEXT_HOP);
  resin_x86_writer_put_mov_reg_reg_ptr (cw, RESIN_X86_XDI, RESIN_X86_XDX);

  resin_x86_writer_put_call_address_with_aligned_arguments (cw, RESIN_CALL_CAPI,
      RESIN_ADDRESS (_resin_function_context_end_invocation), 3,
      RESIN_ARG_REGISTER, RESIN_X86_XDI,
      RESIN_ARG_REGISTER, RESIN_X86_XSI,
      RESIN_ARG_REGISTER, RESIN_X86_XDX);

  resin_emit_epilog (cw, RESIN_POINT_LEAVE);
}

static void
resin_emit_ibt_landing_pad (ResinX86Writer * cw)
{
  if ((cw->cpu_features & RESIN_CPU_CET_IBT) == 0)
    return;

  resin_x86_writer_put_endbr (cw);
}

static void
resin_emit_prolog (ResinX86Writer * cw,
                 gssize stack_displacement)
{
  guint8 fxsave[] = {
    0x0f, 0xae, 0x04, 0x24 /* fxsave [esp] */
  };

  /*
   * Set up our stack frame:
   *
   * [function_ctx/next_hop] <-- already pushed before the branch to our thunk
   * [cpu_flags]
   * [cpu_context] <-- xbx points to the start of the cpu_context
   * [alignment_padding]
   * [extended_context] <-- cpu_context.xmm points into the fxsave image here
   */
  resin_x86_writer_put_pushfx (cw);
  resin_x86_writer_put_cld (cw); /* C ABI mandates this */
  resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_XSP,
      sizeof (((ResinCpuContext *) NULL)->xmm)); /* ResinCpuContext.xmm */
  resin_x86_writer_put_pushax (cw); /* all of ResinCpuContext except for xip/xmm */
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSP,
      RESIN_X86_XSP, -((gssize) sizeof (gpointer))); /* ResinCpuContext.xip */

  /* fixup the ResinCpuContext stack pointer */
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XAX,
      RESIN_X86_XSP, RESIN_FRAME_OFFSET_TOP + stack_displacement);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw,
      RESIN_X86_XSP, RESIN_CPU_CONTEXT_OFFSET_XSP,
      RESIN_X86_XAX);

  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XBX, RESIN_X86_XSP);
  resin_x86_writer_put_and_reg_u32 (cw, RESIN_X86_XSP, (guint32) ~(16 - 1));
  resin_x86_writer_put_sub_reg_imm (cw, RESIN_X86_XSP, 512);
  resin_x86_writer_put_bytes (cw, fxsave, sizeof (fxsave));

  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XAX,
      RESIN_X86_XSP, RESIN_FXSAVE_OFFSET_XMM);
  resin_x86_writer_put_mov_reg_offset_ptr_reg (cw,
      RESIN_X86_XBX, G_STRUCT_OFFSET (ResinCpuContext, xmm),
      RESIN_X86_XAX);
}

static void
resin_emit_epilog (ResinX86Writer * cw,
                 ResinPointCut point_cut)
{
  guint8 fxrstor[] = {
    0x0f, 0xae, 0x0c, 0x24 /* fxrstor [esp] */
  };

  resin_x86_writer_put_bytes (cw, fxrstor, sizeof (fxrstor));
  resin_x86_writer_put_mov_reg_reg (cw, RESIN_X86_XSP, RESIN_X86_XBX);

  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSP,
      RESIN_X86_XSP, sizeof (gpointer)); /* discard
                                          ResinCpuContext.xip */
  resin_x86_writer_put_popax (cw);
  resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSP, RESIN_X86_XSP,
      sizeof (((ResinCpuContext *) NULL)->xmm)); /* discard ResinCpuContext.xmm */
  resin_x86_writer_put_popfx (cw);

  if (point_cut == RESIN_POINT_LEAVE)
  {
    resin_x86_writer_put_ret (cw);
  }
  else
  {
    /* Emulate a ret without affecting the shadow stack. */
    resin_x86_writer_put_lea_reg_reg_offset (cw, RESIN_X86_XSP,
        RESIN_X86_XSP, sizeof (gpointer));
    resin_x86_writer_put_jmp_reg_offset_ptr (cw, RESIN_X86_XSP,
        -((gssize) sizeof (gpointer)));
  }
}
