/*
 * Copyright (C) 2016-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "interceptor-arm-fixture.c"

TESTLIST_BEGIN (interceptor_arm)
#ifndef HAVE_IOS
  TESTENTRY (attach_to_unaligned_function)
#endif
  TESTENTRY (attach_to_thumb_thunk_reading_lr)
  TESTENTRY (attach_to_thumb_function_reading_lr)
  TESTENTRY (attach_to_thumb_thunk_passing_lr)
TESTLIST_END ()

#ifndef HAVE_IOS

/*
 * XXX: Although this problem also applies to iOS we don't want to run this
 *      test there until we have an easy JIT API for hiding the annoying
 *      details necessary to deal with code-signing.
 */

#include "resinthumbwriter.h"

TESTCASE (attach_to_unaligned_function)
{
  gpointer page, code;
  gsize page_size;
  ResinThumbWriter tw;
  gint (* f) (void);

  page_size = resin_query_page_size ();
  page = resin_memory_allocate (NULL, page_size, page_size, RESIN_PAGE_RWX);
  code = page + 2;

  /* Aligned on a 2 byte boundary and minimum 14 bytes long */
  resin_thumb_writer_init (&tw, code);
  resin_thumb_writer_put_push_regs (&tw, 8,
      ARM_REG_R1, ARM_REG_R2, ARM_REG_R3, ARM_REG_R4, ARM_REG_R5, ARM_REG_R6,
      ARM_REG_R7, ARM_REG_LR);
  resin_thumb_writer_put_nop (&tw);
  resin_thumb_writer_put_nop (&tw);
  resin_thumb_writer_put_nop (&tw);
  resin_thumb_writer_put_nop (&tw);
  resin_thumb_writer_put_ldr_reg_u32 (&tw, ARM_REG_R0, 1337);
  resin_thumb_writer_put_pop_regs (&tw, 8,
      ARM_REG_R1, ARM_REG_R2, ARM_REG_R3, ARM_REG_R4, ARM_REG_R5, ARM_REG_R6,
      ARM_REG_R7, ARM_REG_PC);
  resin_thumb_writer_flush (&tw);
  resin_clear_cache (tw.base, resin_thumb_writer_offset (&tw));
  resin_thumb_writer_clear (&tw);

  f = code + 1;

  interceptor_fixture_attach (fixture, 0, f, '>', '<');
  g_assert_cmpint (f (), ==, 1337);
  g_assert_cmpstr (fixture->result->str, ==, "><");

  g_string_truncate (fixture->result, 0);
  interceptor_fixture_detach (fixture, 0);
  g_assert_cmpint (f (), ==, 1337);
  g_assert_cmpstr (fixture->result->str, ==, "");

  resin_memory_free (page, page_size);
}

#endif

typedef struct _ResinEmitLrThunkContext ResinEmitLrThunkContext;
typedef struct _ResinEmitLrFuncContext ResinEmitLrFuncContext;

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

static gpointer allocate_code_near_module_header (gsize size);
static void resin_emit_lr_thunk (gpointer mem, gpointer user_data);
static void resin_emit_lr_func (gpointer mem, gpointer user_data);
static void resin_emit_lr_passing_thunk (gpointer mem, gpointer user_data);

TESTCASE (attach_to_thumb_thunk_reading_lr)
{
  gsize code_size;
  ResinEmitLrThunkContext ctx;

  if ((resin_query_cpu_features () & RESIN_CPU_THUMB2) == 0)
  {
    g_test_skip ("Redirecting a 4-byte thunk needs Thumb-2");
    return;
  }

  code_size = resin_query_page_size ();

  ctx.code = allocate_code_near_module_header (code_size);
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

static gpointer
allocate_code_near_module_header (gsize size)
{
  ResinAddressSpec spec;
  gpointer code;

  spec.near_address = GSIZE_TO_POINTER (
      resin_module_get_range (resin_process_get_libc_module ())->base_address);
  spec.max_distance = RESIN_THUMB_B_MAX_DISTANCE - 4096;

  code = resin_memory_allocate_near (&spec, size, resin_query_page_size (),
      RESIN_PAGE_RW);
  g_assert_nonnull (code);

  return code;
}

static void
resin_emit_lr_thunk (gpointer mem,
                   gpointer user_data)
{
  ResinEmitLrThunkContext * ctx = user_data;
  ResinThumbWriter tw;
  const gchar * thunk_start = "thunk_start";
  const gchar * inner_start = "inner_start";

  resin_thumb_writer_init (&tw, mem);
  tw.pc = RESIN_ADDRESS (ctx->code);

  ctx->run = GSIZE_TO_POINTER (tw.pc | 1);
  resin_thumb_writer_put_push_regs (&tw, 1, ARM_REG_LR);
  resin_thumb_writer_put_bl_label (&tw, thunk_start);
  ctx->expected_lr = tw.pc | 1;
  resin_thumb_writer_put_pop_regs (&tw, 1, ARM_REG_PC);

  ctx->thunk = GSIZE_TO_POINTER (tw.pc | 1);
  resin_thumb_writer_put_label (&tw, thunk_start);
  resin_thumb_writer_put_mov_reg_reg (&tw, ARM_REG_R3, ARM_REG_LR);
  resin_thumb_writer_put_b_label (&tw, inner_start);

  resin_thumb_writer_put_label (&tw, inner_start);
  resin_thumb_writer_put_mov_reg_reg (&tw, ARM_REG_R0, ARM_REG_R3);
  resin_thumb_writer_put_bx_reg (&tw, ARM_REG_LR);

  resin_thumb_writer_clear (&tw);
}

TESTCASE (attach_to_thumb_function_reading_lr)
{
  gsize code_size;
  ResinEmitLrFuncContext ctx;

  code_size = resin_query_page_size ();

  ctx.code = allocate_code_near_module_header (code_size);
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
  ResinThumbWriter tw;
  const gchar * func_start = "func_start";

  resin_thumb_writer_init (&tw, mem);
  tw.pc = RESIN_ADDRESS (ctx->code);

  ctx->run = GSIZE_TO_POINTER (tw.pc | 1);
  resin_thumb_writer_put_push_regs (&tw, 1, ARM_REG_LR);
  resin_thumb_writer_put_bl_label (&tw, func_start);
  ctx->caller_lr = tw.pc | 1;
  resin_thumb_writer_put_pop_regs (&tw, 1, ARM_REG_PC);

  ctx->func = GSIZE_TO_POINTER (tw.pc | 1);
  resin_thumb_writer_put_label (&tw, func_start);
  resin_thumb_writer_put_push_regs (&tw, 1, ARM_REG_LR);
  resin_thumb_writer_put_nop (&tw);
  resin_thumb_writer_put_nop (&tw);
  resin_thumb_writer_put_mov_reg_reg (&tw, ARM_REG_R0, ARM_REG_LR);
  resin_thumb_writer_put_pop_regs (&tw, 1, ARM_REG_PC);

  resin_thumb_writer_clear (&tw);
}

TESTCASE (attach_to_thumb_thunk_passing_lr)
{
  gsize code_size;
  ResinEmitLrThunkContext ctx;

  code_size = resin_query_page_size ();

  ctx.code = allocate_code_near_module_header (code_size);
  ctx.run = NULL;
  ctx.thunk = NULL;
  ctx.expected_lr = 0;

  resin_memory_patch_code (ctx.code, code_size, resin_emit_lr_passing_thunk, &ctx);

  g_assert_cmphex (ctx.run (), ==, ctx.expected_lr);

  interceptor_fixture_attach (fixture, 0, ctx.thunk, '>', '<');
  g_assert_cmphex (ctx.run (), ==, ctx.expected_lr);
  g_assert_cmpstr (fixture->result->str, ==, "><");

  interceptor_fixture_detach (fixture, 0);
  resin_memory_free (ctx.code, code_size);
}

static void
resin_emit_lr_passing_thunk (gpointer mem,
                           gpointer user_data)
{
  ResinEmitLrThunkContext * ctx = user_data;
  ResinThumbWriter tw;
  const gchar * thunk_start = "thunk_start";
  const gchar * inner_start = "inner_start";

  resin_thumb_writer_init (&tw, mem);
  tw.pc = RESIN_ADDRESS (ctx->code);

  ctx->run = GSIZE_TO_POINTER (tw.pc | 1);
  resin_thumb_writer_put_push_regs (&tw, 1, ARM_REG_LR);
  resin_thumb_writer_put_bl_label (&tw, thunk_start);
  ctx->expected_lr = tw.pc | 1;
  resin_thumb_writer_put_pop_regs (&tw, 1, ARM_REG_PC);

  ctx->thunk = GSIZE_TO_POINTER (tw.pc | 1);
  resin_thumb_writer_put_label (&tw, thunk_start);
  resin_thumb_writer_put_push_regs (&tw, 2, ARM_REG_R4, ARM_REG_LR);
  resin_thumb_writer_put_mov_reg_reg (&tw, ARM_REG_R0, ARM_REG_LR);
  resin_thumb_writer_put_bl_label (&tw, inner_start);
  resin_thumb_writer_put_pop_regs (&tw, 2, ARM_REG_R4, ARM_REG_PC);

  resin_thumb_writer_put_label (&tw, inner_start);
  resin_thumb_writer_put_bx_reg (&tw, ARM_REG_LR);

  resin_thumb_writer_clear (&tw);
}
