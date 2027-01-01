/*
 * Copyright (C) 2019-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "interceptor-arm64-fixture.c"

TESTLIST_BEGIN (interceptor_arm64)
  TESTENTRY (attach_to_thunk_reading_lr)
  TESTENTRY (attach_to_function_reading_lr)
  TESTENTRY (attach_with_custom_scratch_register)
  TESTENTRY (attach_rejects_scratch_register_used_by_prologue)
  TESTENTRY (attach_to_undecodable_address_fails)
  TESTENTRY (attach_to_stub_should_resolve_to_target)
  TESTENTRY (attach_to_plt_entry_should_resolve_to_target)
  TESTENTRY (attach_to_unbound_plt_entry_should_leave_resolver_alone)
TESTLIST_END ()

#define TEST_BTI_C 0xd503245f
#define TEST_STP_X16_X30_SP_PRE_DEC_16 0xa9bf7bf0

typedef struct _ResinEmitLrThunkContext ResinEmitLrThunkContext;
typedef struct _ResinEmitLrFuncContext ResinEmitLrFuncContext;
typedef struct _ResinEmitConstFuncContext ResinEmitConstFuncContext;
typedef struct _ResinEmitStubContext ResinEmitStubContext;
typedef enum _ResinStubKind ResinStubKind;

struct _ResinEmitLrThunkContext
{
  gpointer code;
  gsize (* run) (void);
  gsize (* thunk) (void);
  gsize expected_lr;
};

struct _ResinEmitLrFuncContext
{
  gpointer code;
  gsize (* run) (void);
  gsize (* func) (void);
  gsize caller_lr;
};

struct _ResinEmitConstFuncContext
{
  gpointer code;
  gsize (* run) (void);
  gboolean clobber_x7;
};

enum _ResinStubKind
{
  RESIN_STUB_MACH_O,
  RESIN_STUB_PLT_ENTRY,
  RESIN_STUB_UNBOUND_PLT_ENTRY,
};

struct _ResinEmitStubContext
{
  gpointer code;
  ResinStubKind kind;
  gsize (* stub) (void);
  gsize (* target) (void);
  gconstpointer plt_header;
  gsize plt_header_size;
};

static void resin_emit_lr_thunk (gpointer mem, gpointer user_data);
static void resin_emit_lr_func (gpointer mem, gpointer user_data);
static void resin_emit_const_func (gpointer mem, gpointer user_data);
static void test_attach_to_stub_resolves_to_target (
    InterceptorFixture * fixture, ResinStubKind kind);
static void resin_emit_stub (gpointer mem, gpointer user_data);

TESTCASE (attach_to_thunk_reading_lr)
{
  const gsize code_size_in_pages = 1;
  gsize page_size, code_size;
  ResinEmitLrThunkContext ctx;

  page_size = resin_query_page_size ();
  code_size = code_size_in_pages * page_size;
  ctx.code = resin_memory_allocate (NULL, code_size, page_size, RESIN_PAGE_RW);
  ctx.run = NULL;
  ctx.thunk = NULL;
  ctx.expected_lr = 0;

  resin_memory_patch_code (ctx.code, code_size, resin_emit_lr_thunk, &ctx);

  g_assert_cmphex (ctx.run (), ==, ctx.expected_lr);

  interceptor_fixture_attach (fixture, 0, ctx.thunk, '>', '<');
  g_assert_cmphex (ctx.run (), ==, ctx.expected_lr);
  g_assert_cmpstr (fixture->result->str, ==, "><");

  interceptor_fixture_detach (fixture, 0);
  resin_memory_free (ctx.code, code_size);
}

static void
resin_emit_lr_thunk (gpointer mem,
                   gpointer user_data)
{
  ResinEmitLrThunkContext * ctx = user_data;
  ResinArm64Writer aw;
  const gchar * thunk_start = "thunk_start";
  const gchar * inner_start = "inner_start";

  resin_arm64_writer_init (&aw, mem);
  aw.pc = RESIN_ADDRESS (ctx->code);

  ctx->run = resin_sign_code_pointer (GSIZE_TO_POINTER (aw.pc));
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X19, ARM64_REG_LR);
  resin_arm64_writer_put_bl_label (&aw, thunk_start);
  ctx->expected_lr = aw.pc;
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X19, ARM64_REG_LR);
  resin_arm64_writer_put_ret (&aw);

  ctx->thunk = GSIZE_TO_POINTER (aw.pc);
  resin_arm64_writer_put_label (&aw, thunk_start);
  resin_arm64_writer_put_mov_reg_reg (&aw, ARM64_REG_X3, ARM64_REG_LR);
  resin_arm64_writer_put_b_label (&aw, inner_start);

  resin_arm64_writer_put_label (&aw, inner_start);
  resin_arm64_writer_put_mov_reg_reg (&aw, ARM64_REG_X0, ARM64_REG_X3);
  resin_arm64_writer_put_ret (&aw);

  resin_arm64_writer_clear (&aw);
}

TESTCASE (attach_to_function_reading_lr)
{
  const gsize code_size_in_pages = 1;
  gsize page_size, code_size;
  ResinEmitLrFuncContext ctx;

  page_size = resin_query_page_size ();
  code_size = code_size_in_pages * page_size;
  ctx.code = resin_memory_allocate (NULL, code_size, page_size, RESIN_PAGE_RW);
  ctx.run = NULL;
  ctx.func = NULL;
  ctx.caller_lr = 0;

  resin_memory_patch_code (ctx.code, code_size, resin_emit_lr_func, &ctx);

  g_assert_cmphex (ctx.run (), ==, ctx.caller_lr);

  interceptor_fixture_attach (fixture, 0, ctx.func, '>', '<');
  g_assert_cmphex (ctx.run (), !=, ctx.caller_lr);
  g_assert_cmpstr (fixture->result->str, ==, "><");

  interceptor_fixture_detach (fixture, 0);
  resin_memory_free (ctx.code, code_size);
}

static void
resin_emit_lr_func (gpointer mem,
                  gpointer user_data)
{
  ResinEmitLrFuncContext * ctx = user_data;
  ResinArm64Writer aw;
  const gchar * func_start = "func_start";

  resin_arm64_writer_init (&aw, mem);
  aw.pc = RESIN_ADDRESS (ctx->code);

  ctx->run = resin_sign_code_pointer (GSIZE_TO_POINTER (aw.pc));
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X19, ARM64_REG_LR);
  resin_arm64_writer_put_bl_label (&aw, func_start);
  ctx->caller_lr = aw.pc;
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X19, ARM64_REG_LR);
  resin_arm64_writer_put_ret (&aw);

  ctx->func = GSIZE_TO_POINTER (aw.pc);
  resin_arm64_writer_put_label (&aw, func_start);
  resin_arm64_writer_put_push_reg_reg (&aw, ARM64_REG_X19, ARM64_REG_X20);
  resin_arm64_writer_put_nop (&aw);
  resin_arm64_writer_put_nop (&aw);
  resin_arm64_writer_put_mov_reg_reg (&aw, ARM64_REG_X0, ARM64_REG_LR);
  resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X19, ARM64_REG_X20);
  resin_arm64_writer_put_ret (&aw);

  resin_arm64_writer_clear (&aw);
}

TESTCASE (attach_with_custom_scratch_register)
{
  const gsize code_size_in_pages = 1;
  gsize page_size, code_size;
  ResinEmitConstFuncContext ctx;
  Arm64ListenerContext * lc;
  ResinAttachOptions options = { 0, };

  page_size = resin_query_page_size ();
  code_size = code_size_in_pages * page_size;
  ctx.code = resin_memory_allocate (NULL, code_size, page_size, RESIN_PAGE_RW);
  ctx.run = NULL;
  ctx.clobber_x7 = FALSE;

  resin_memory_patch_code (ctx.code, code_size, resin_emit_const_func, &ctx);

  g_assert_cmphex (ctx.run (), ==, 1337);

  lc = g_slice_new0 (Arm64ListenerContext);
  lc->listener = test_callback_listener_new ();
  lc->listener->on_enter =
      (TestCallbackListenerFunc) arm64_listener_context_on_enter;
  lc->listener->on_leave =
      (TestCallbackListenerFunc) arm64_listener_context_on_leave;
  lc->listener->user_data = lc;
  lc->fixture = fixture;
  lc->enter_char = '>';
  lc->leave_char = '<';

  options.instrumentation.scratch_register = ARM64_REG_X7;
  g_assert_cmpint (resin_interceptor_attach (fixture->interceptor, ctx.run,
      RESIN_INVOCATION_LISTENER (lc->listener), &options), ==, RESIN_ATTACH_OK);

  g_assert_cmphex (ctx.run (), ==, 1337);
  g_assert_cmpstr (fixture->result->str, ==, "><");

  resin_interceptor_detach (fixture->interceptor,
      RESIN_INVOCATION_LISTENER (lc->listener));
  arm64_listener_context_free (lc);
  resin_memory_free (ctx.code, code_size);
}

TESTCASE (attach_rejects_scratch_register_used_by_prologue)
{
  const gsize code_size_in_pages = 1;
  gsize page_size, code_size;
  ResinEmitConstFuncContext ctx;
  TestCallbackListener * listener;
  ResinAttachOptions options = { 0, };

  page_size = resin_query_page_size ();
  code_size = code_size_in_pages * page_size;
  ctx.code = resin_memory_allocate (NULL, code_size, page_size, RESIN_PAGE_RW);
  ctx.run = NULL;
  ctx.clobber_x7 = TRUE;

  resin_memory_patch_code (ctx.code, code_size, resin_emit_const_func, &ctx);

  listener = test_callback_listener_new ();

  options.instrumentation.scratch_register = ARM64_REG_X7;
  g_assert_cmpint (resin_interceptor_attach (fixture->interceptor, ctx.run,
      RESIN_INVOCATION_LISTENER (listener), &options), ==,
      RESIN_ATTACH_WRONG_SIGNATURE);

  g_object_unref (listener);
  resin_memory_free (ctx.code, code_size);
}

static void
resin_emit_const_func (gpointer mem,
                     gpointer user_data)
{
  ResinEmitConstFuncContext * ctx = user_data;
  ResinArm64Writer aw;

  resin_arm64_writer_init (&aw, mem);
  aw.pc = RESIN_ADDRESS (ctx->code);

  ctx->run = resin_sign_code_pointer (GSIZE_TO_POINTER (aw.pc));
  if (ctx->clobber_x7)
    resin_arm64_writer_put_mov_reg_reg (&aw, ARM64_REG_X7, ARM64_REG_X7);
  resin_arm64_writer_put_ldr_reg_u64 (&aw, ARM64_REG_X0, 1337);
  resin_arm64_writer_put_nop (&aw);
  resin_arm64_writer_put_nop (&aw);
  resin_arm64_writer_put_nop (&aw);
  resin_arm64_writer_put_ret (&aw);

  resin_arm64_writer_clear (&aw);
}

TESTCASE (attach_to_undecodable_address_fails)
{
  gsize page_size, code_size;
  guint8 * code;
  TestCallbackListener * listener;

  page_size = resin_query_page_size ();
  code_size = page_size;
  code = resin_memory_allocate (NULL, code_size, page_size, RESIN_PAGE_RW);
  /* 0xfffffdf8 is not a valid A64 instruction. */
  *((guint32 *) code) = GUINT32_TO_LE (0xfffffdf8);
  *((guint32 *) (code + 4)) = GUINT32_TO_LE (0xd65f03c0); /* ret */
  resin_mprotect (code, code_size, RESIN_PAGE_RX);

  listener = test_callback_listener_new ();

  g_assert_cmpint (resin_interceptor_attach (fixture->interceptor, code,
      RESIN_INVOCATION_LISTENER (listener), NULL), ==,
      RESIN_ATTACH_INVALID_INSTRUCTION);

  g_object_unref (listener);
  resin_memory_free (code, code_size);
}

TESTCASE (attach_to_stub_should_resolve_to_target)
{
  test_attach_to_stub_resolves_to_target (fixture, RESIN_STUB_MACH_O);
}

TESTCASE (attach_to_plt_entry_should_resolve_to_target)
{
  test_attach_to_stub_resolves_to_target (fixture, RESIN_STUB_PLT_ENTRY);
}

TESTCASE (attach_to_unbound_plt_entry_should_leave_resolver_alone)
{
  gsize page_size;
  ResinEmitStubContext ctx;
  gpointer original_plt_header;

  page_size = resin_query_page_size ();
  ctx.code = resin_memory_allocate (NULL, page_size, page_size, RESIN_PAGE_RW);
  ctx.kind = RESIN_STUB_UNBOUND_PLT_ENTRY;
  ctx.stub = NULL;
  ctx.target = NULL;
  ctx.plt_header = NULL;
  ctx.plt_header_size = 0;

  resin_memory_patch_code (ctx.code, page_size, resin_emit_stub, &ctx);

  g_assert_cmphex (ctx.stub (), ==, 1337);
  original_plt_header = g_memdup2 (ctx.plt_header, ctx.plt_header_size);

  interceptor_fixture_attach (fixture, 0, ctx.stub, '>', '<');
  g_assert_cmphex (ctx.stub (), ==, 1337);
  g_assert_cmpstr (fixture->result->str, ==, "><");
  g_assert_cmpint (memcmp (ctx.plt_header, original_plt_header,
      ctx.plt_header_size), ==, 0);

  interceptor_fixture_detach (fixture, 0);
  g_free (original_plt_header);
  resin_memory_free (ctx.code, page_size);
}

static void
test_attach_to_stub_resolves_to_target (InterceptorFixture * fixture,
                                        ResinStubKind kind)
{
  gsize page_size;
  ResinEmitStubContext ctx;

  page_size = resin_query_page_size ();
  ctx.code = resin_memory_allocate (NULL, page_size, page_size, RESIN_PAGE_RW);
  ctx.kind = kind;
  ctx.stub = NULL;
  ctx.target = NULL;
  ctx.plt_header = NULL;
  ctx.plt_header_size = 0;

  resin_memory_patch_code (ctx.code, page_size, resin_emit_stub, &ctx);

  g_assert_cmphex (ctx.stub (), ==, 1337);

  interceptor_fixture_attach (fixture, 0, ctx.stub, '>', '<');
  g_assert_cmphex (ctx.target (), ==, 1337);
  g_assert_cmpstr (fixture->result->str, ==, "><");

  interceptor_fixture_detach (fixture, 0);
  resin_memory_free (ctx.code, page_size);
}

static void
resin_emit_stub (gpointer mem,
               gpointer user_data)
{
  ResinEmitStubContext * ctx = user_data;
  ResinArm64Writer aw;
  ResinAddress slot, slot_page;
  guint slot_offset;
  gconstpointer slot_value;

  resin_arm64_writer_init (&aw, mem);
  aw.pc = RESIN_ADDRESS (ctx->code);

  ctx->target = resin_sign_code_pointer (GSIZE_TO_POINTER (aw.pc));
  resin_arm64_writer_put_ldr_reg_u64 (&aw, ARM64_REG_X0, 1337);
  resin_arm64_writer_put_nop (&aw);
  resin_arm64_writer_put_nop (&aw);
  resin_arm64_writer_put_nop (&aw);
  resin_arm64_writer_put_ret (&aw);
  resin_arm64_writer_flush (&aw);

  slot_value = ctx->target;
  if (ctx->kind == RESIN_STUB_UNBOUND_PLT_ENTRY)
  {
    ctx->plt_header = GSIZE_TO_POINTER (aw.pc);
    slot_value = resin_sign_code_pointer (GSIZE_TO_POINTER (aw.pc));
    resin_arm64_writer_put_instruction (&aw, TEST_STP_X16_X30_SP_PRE_DEC_16);
    resin_arm64_writer_put_pop_reg_reg (&aw, ARM64_REG_X16, ARM64_REG_LR);
    resin_arm64_writer_put_b_imm (&aw, RESIN_ADDRESS (ctx->code));
    ctx->plt_header_size = aw.pc - RESIN_ADDRESS (ctx->plt_header);
  }

  if (aw.pc % sizeof (ResinAddress) != 0)
    resin_arm64_writer_put_nop (&aw);

  slot = aw.pc;
  *((ResinAddress *) aw.code) = RESIN_ADDRESS (slot_value);
  resin_arm64_writer_skip (&aw, sizeof (ResinAddress));
  slot_page = slot & ~G_GUINT64_CONSTANT (0xfff);
  slot_offset = slot & 0xfff;

  ctx->stub = resin_sign_code_pointer (GSIZE_TO_POINTER (aw.pc));
  switch (ctx->kind)
  {
    case RESIN_STUB_MACH_O:
      resin_arm64_writer_put_adrp_reg_address (&aw, ARM64_REG_X16, slot_page);
      resin_arm64_writer_put_ldr_reg_reg_offset (&aw, ARM64_REG_X16,
          ARM64_REG_X16, slot_offset);
      resin_arm64_writer_put_br_reg (&aw, ARM64_REG_X16);
      break;
    case RESIN_STUB_PLT_ENTRY:
    case RESIN_STUB_UNBOUND_PLT_ENTRY:
      resin_arm64_writer_put_instruction (&aw, TEST_BTI_C);
      resin_arm64_writer_put_adrp_reg_address (&aw, ARM64_REG_X16, slot_page);
      resin_arm64_writer_put_ldr_reg_reg_offset (&aw, ARM64_REG_X17,
          ARM64_REG_X16, slot_offset);
      resin_arm64_writer_put_add_reg_reg_imm (&aw, ARM64_REG_X16,
          ARM64_REG_X16, slot_offset);
      resin_arm64_writer_put_br_reg (&aw, ARM64_REG_X17);
      break;
  }

  resin_arm64_writer_clear (&aw);
}
