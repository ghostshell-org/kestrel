/*
 * Copyright (C) 2014-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 * Copyright (C) 2023-2026 Håvard Sørbø <havard@hsorbo.no>
 * Copyright (C) 2026 inforcqb <fanjiawei080615@qq.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "arm64writer-fixture.c"

TESTLIST_BEGIN (arm64writer)
  TESTENTRY (cbz_reg_label)
  TESTENTRY (tbnz_reg_imm_imm)

  TESTENTRY (b_imm)
  TESTENTRY (b_label)
  TESTENTRY (bl_imm)
  TESTENTRY (bl_label)
  TESTENTRY (br_reg)
  TESTENTRY (jmp_reg)
  TESTENTRY (jmp_reg_with_ptrauth)
  TESTENTRY (jmp_reg_no_auth)
  TESTENTRY (jmp_reg_no_auth_with_ptrauth)
  TESTENTRY (bti)
  TESTENTRY (blr_reg)
  TESTENTRY (paciza_reg)
  TESTENTRY (ret)

  TESTENTRY (push_reg_reg)
  TESTENTRY (pop_reg_reg)
  TESTENTRY (ldr_x_address)
  TESTENTRY (ldr_d_address)
#ifdef HAVE_ARM64
  TESTENTRY (ldr_in_large_block)
#endif
  TESTENTRY (ldr_integer_reg_reg_imm)
  TESTENTRY (ldr_integer_reg_reg_imm_mode)
  TESTENTRY (ldr_fp_reg_reg_imm)
  TESTENTRY (ldur_reg_reg_offset)
  TESTENTRY (ldrsw_reg_reg_imm)
  TESTENTRY (str_integer_reg_reg_imm)
  TESTENTRY (str_integer_reg_reg_imm_mode)
  TESTENTRY (str_fp_reg_reg_imm)
  TESTENTRY (mov_reg_reg)
  TESTENTRY (uxtw_reg_reg)
  TESTENTRY (add_reg_reg_imm)
  TESTENTRY (sub_reg_reg_imm)
  TESTENTRY (sub_reg_reg_reg)
  TESTENTRY (and_reg_reg_imm)
  TESTENTRY (and_reg_reg_neg_imm)
  TESTENTRY (eor_reg_reg_reg)
  TESTENTRY (eor_reg_reg_imm)
  TESTENTRY (tst_reg_imm)
  TESTENTRY (cmp_reg_reg)
  TESTENTRY (mrs_reg_sysreg)

  TESTENTRY (call_reg)

  TESTENTRY (reference_log)
  TESTENTRY (absolute_calls)
  TESTENTRY (literal_pool)
  TESTENTRY (literal_pool_is_aligned)
TESTLIST_END ()

#ifdef HAVE_ARM64
static void resin_emit_ldr_in_large_block (gpointer mem, gpointer user_data);
#endif
static void assert_reference_equals (const ResinArm64Reference * reference,
    ResinArm64ReferenceKind kind, ResinAddress pc, ResinAddress target);

TESTCASE (call_reg)
{
  resin_arm64_writer_put_call_reg_with_arguments (&fixture->aw, ARM64_REG_X3,
      2,
      RESIN_ARG_REGISTER, ARM64_REG_X5,
      RESIN_ARG_REGISTER, ARM64_REG_W7);
  assert_output_n_equals (0, 0xd3407ce1); /* uxtw x1, w7 */
  assert_output_n_equals (1, 0xaa0503e0); /* mov x0, x5 */
  assert_output_n_equals (2, 0xd63f0060); /* blr x3 */
}

TESTCASE (cbz_reg_label)
{
  const gchar * beach_lbl = "beach";

  resin_arm64_writer_put_cbz_reg_label (&fixture->aw, ARM64_REG_W5, beach_lbl);
  resin_arm64_writer_put_cbz_reg_label (&fixture->aw, ARM64_REG_X7, beach_lbl);
  resin_arm64_writer_put_brk_imm (&fixture->aw, 1);
  resin_arm64_writer_put_brk_imm (&fixture->aw, 2);
  resin_arm64_writer_put_brk_imm (&fixture->aw, 3);
  resin_arm64_writer_put_brk_imm (&fixture->aw, 4);
  resin_arm64_writer_put_brk_imm (&fixture->aw, 5);
  resin_arm64_writer_put_brk_imm (&fixture->aw, 6);

  resin_arm64_writer_put_label (&fixture->aw, beach_lbl);
  resin_arm64_writer_put_nop (&fixture->aw);

  resin_arm64_writer_flush (&fixture->aw);

  assert_output_n_equals (0, 0x34000105); /* cbz w5, beach */
  assert_output_n_equals (1, 0xb40000e7); /* cbz x7, beach */
  assert_output_n_equals (2, 0xd4200020); /* brk #1 */
  assert_output_n_equals (3, 0xd4200040); /* brk #2 */
  assert_output_n_equals (4, 0xd4200060); /* brk #3 */
  assert_output_n_equals (5, 0xd4200080); /* brk #4 */
  assert_output_n_equals (6, 0xd42000a0); /* brk #5 */
  assert_output_n_equals (7, 0xd42000c0); /* brk #6 */
  /* beach: */
  assert_output_n_equals (8, 0xd503201f); /* nop */
}

TESTCASE (tbnz_reg_imm_imm)
{
  ResinAddress target = RESIN_ADDRESS (fixture->aw.pc + 8);

  resin_arm64_writer_put_tbnz_reg_imm_imm (&fixture->aw, ARM64_REG_X17, 0,
      target);
  assert_output_n_equals (0, 0x37000051);

  resin_arm64_writer_put_tbnz_reg_imm_imm (&fixture->aw, ARM64_REG_X17, 33,
      target);
  assert_output_n_equals (1, 0xb7080031);
}

TESTCASE (b_imm)
{
  ResinArm64Writer * aw = &fixture->aw;

  ResinAddress from = 1024;
  g_assert_true (resin_arm64_writer_can_branch_directly_between (aw, from,
      1024 + 134217727));
  g_assert_false (resin_arm64_writer_can_branch_directly_between (aw, from,
      1024 + 134217728));

  from = 1024 + 134217728;
  g_assert_true (resin_arm64_writer_can_branch_directly_between (aw, from,
      1024));
  g_assert_false (resin_arm64_writer_can_branch_directly_between (aw, from,
      1023));

  aw->pc = 1024;
  resin_arm64_writer_put_b_imm (aw, 2048);
  assert_output_n_equals (0, 0x14000100);
}

TESTCASE (b_label)
{
  const gchar * next_lbl = "next";

  resin_arm64_writer_put_b_label (&fixture->aw, next_lbl);
  resin_arm64_writer_put_nop (&fixture->aw);
  resin_arm64_writer_put_label (&fixture->aw, next_lbl);
  resin_arm64_writer_put_nop (&fixture->aw);

  resin_arm64_writer_flush (&fixture->aw);

  assert_output_n_equals (0, 0x14000002); /* b next */
  assert_output_n_equals (1, 0xd503201f); /* nop */
  /* next: */
  assert_output_n_equals (2, 0xd503201f); /* nop */
}

TESTCASE (bl_imm)
{
  fixture->aw.pc = 1024;
  resin_arm64_writer_put_bl_imm (&fixture->aw, 1028);
  assert_output_n_equals (0, 0x94000001);
}

TESTCASE (bl_label)
{
  const gchar * next_lbl = "next";

  resin_arm64_writer_put_bl_label (&fixture->aw, next_lbl);
  resin_arm64_writer_put_nop (&fixture->aw);
  resin_arm64_writer_put_label (&fixture->aw, next_lbl);
  resin_arm64_writer_put_nop (&fixture->aw);

  resin_arm64_writer_flush (&fixture->aw);

  assert_output_n_equals (0, 0x94000002); /* bl next */
  assert_output_n_equals (1, 0xd503201f); /* nop */
  /* next: */
  assert_output_n_equals (2, 0xd503201f); /* nop */
}

TESTCASE (br_reg)
{
  resin_arm64_writer_put_br_reg (&fixture->aw, ARM64_REG_X3);
  assert_output_n_equals (0, 0xd61f0060);
}

TESTCASE (jmp_reg)
{
  resin_arm64_writer_put_jmp_reg (&fixture->aw, ARM64_REG_X3);
  assert_output_n_equals (0, 0xd65f0060); /* ret x3 */
}

TESTCASE (jmp_reg_with_ptrauth)
{
  fixture->aw.ptrauth_support = RESIN_PTRAUTH_SUPPORTED;

  resin_arm64_writer_put_jmp_reg (&fixture->aw, ARM64_REG_X3);
  assert_output_n_equals (0, 0xd61f087f); /* braaz x3 */
}

TESTCASE (jmp_reg_no_auth)
{
  resin_arm64_writer_put_jmp_reg_no_auth (&fixture->aw, ARM64_REG_X3);
  assert_output_n_equals (0, 0xd65f0060); /* ret x3 */
}

TESTCASE (jmp_reg_no_auth_with_ptrauth)
{
  fixture->aw.ptrauth_support = RESIN_PTRAUTH_SUPPORTED;

  resin_arm64_writer_put_jmp_reg_no_auth (&fixture->aw, ARM64_REG_X3);
  assert_output_n_equals (0, 0xd61f0060); /* br x3 */
}

TESTCASE (bti)
{
  resin_arm64_writer_put_bti (&fixture->aw);
  assert_output_n_equals (0, 0xd50324df); /* bti jc */
}

TESTCASE (blr_reg)
{
  resin_arm64_writer_put_blr_reg (&fixture->aw, ARM64_REG_X5);
  assert_output_n_equals (0, 0xd63f00a0);
}

TESTCASE (paciza_reg)
{
  resin_arm64_writer_put_paciza_reg (&fixture->aw, ARM64_REG_X19);
  assert_output_n_equals (0, 0xdac123f3);
}

TESTCASE (ret)
{
  resin_arm64_writer_put_ret (&fixture->aw);
  assert_output_n_equals (0, 0xd65f03c0);
}

TESTCASE (push_reg_reg)
{
  resin_arm64_writer_put_push_reg_reg (&fixture->aw, ARM64_REG_X3, ARM64_REG_X5);
  assert_output_n_equals (0, 0xa9bf17e3);

  resin_arm64_writer_put_push_reg_reg (&fixture->aw, ARM64_REG_W3, ARM64_REG_W5);
  assert_output_n_equals (1, 0x29bf17e3);

  resin_arm64_writer_put_push_reg_reg (&fixture->aw, ARM64_REG_Q6, ARM64_REG_Q7);
  assert_output_n_equals (2, 0xadbf1fe6);
}

TESTCASE (pop_reg_reg)
{
  resin_arm64_writer_put_pop_reg_reg (&fixture->aw, ARM64_REG_X7, ARM64_REG_X12);
  assert_output_n_equals (0, 0xa8c133e7);

  resin_arm64_writer_put_pop_reg_reg (&fixture->aw, ARM64_REG_W7, ARM64_REG_W12);
  assert_output_n_equals (1, 0x28c133e7);

  resin_arm64_writer_put_pop_reg_reg (&fixture->aw, ARM64_REG_Q6, ARM64_REG_Q7);
  assert_output_n_equals (2, 0xacc11fe6);
}

TESTCASE (ldr_x_address)
{
  resin_arm64_writer_put_ldr_reg_address (&fixture->aw, ARM64_REG_X7,
      0x123456789abcdef0);
  resin_arm64_writer_flush (&fixture->aw);
  assert_output_n_equals (0, 0x58000027);
  g_assert_cmphex (
      *((guint64 *) (((guint8 *) fixture->output) + 4)),
      ==, 0x123456789abcdef0);
}

TESTCASE (ldr_d_address)
{
  resin_arm64_writer_put_ldr_reg_address (&fixture->aw, ARM64_REG_D1,
      0x123456789abcdef0);
  resin_arm64_writer_flush (&fixture->aw);
  assert_output_n_equals (0, 0x5c000021);
  g_assert_cmphex (
      *((guint64 *) (((guint8 *) fixture->output) + 4)),
      ==, 0x123456789abcdef0);
}

#ifdef HAVE_ARM64

TESTCASE (ldr_in_large_block)
{
  const gsize code_size_in_pages = 512;
  gsize page_size, code_size;
  gpointer code;
  gint (* impl) (void);

  page_size = resin_query_page_size ();
  code_size = code_size_in_pages * page_size;
  code = resin_memory_allocate (NULL, code_size, page_size, RESIN_PAGE_RW);
  resin_memory_patch_code (code, code_size, resin_emit_ldr_in_large_block, code);

  impl = resin_sign_code_pointer (code);
  g_assert_cmpint (impl (), ==, 0x1337);

  resin_memory_free (code, code_size);
}

static void
resin_emit_ldr_in_large_block (gpointer mem,
                             gpointer user_data)
{
  gpointer code = user_data;
  ResinArm64Writer aw;
  guint i;

  resin_arm64_writer_init (&aw, mem);
  aw.pc = RESIN_ADDRESS (code);

  resin_arm64_writer_put_ldr_reg_address (&aw, ARM64_REG_X0, 0x1337);
  for (i = 0; i != 262142; i++)
    resin_arm64_writer_put_nop (&aw);
  resin_arm64_writer_put_ret (&aw);

  resin_arm64_writer_clear (&aw);
}

#endif

TESTCASE (ldr_integer_reg_reg_imm)
{
  resin_arm64_writer_put_ldr_reg_reg_offset (&fixture->aw, ARM64_REG_X3,
      ARM64_REG_X5, 16);
  assert_output_n_equals (0, 0xf94008a3);

  resin_arm64_writer_put_ldr_reg_reg_offset (&fixture->aw, ARM64_REG_W3,
      ARM64_REG_X5, 16);
  assert_output_n_equals (1, 0xb94010a3);
}

TESTCASE (ldr_integer_reg_reg_imm_mode)
{
  resin_arm64_writer_put_ldr_reg_reg_offset_mode (&fixture->aw, ARM64_REG_X3,
      ARM64_REG_X5, 16, RESIN_INDEX_POST_ADJUST);
  assert_output_n_equals (0, 0xf84104a3);

  resin_arm64_writer_put_ldr_reg_reg_offset_mode (&fixture->aw, ARM64_REG_W3,
      ARM64_REG_X5, -16, RESIN_INDEX_PRE_ADJUST);
  assert_output_n_equals (1, 0xb85f0ca3);
}

TESTCASE (ldr_fp_reg_reg_imm)
{
  resin_arm64_writer_put_ldr_reg_reg_offset (&fixture->aw, ARM64_REG_S3,
      ARM64_REG_X7, 16);
  assert_output_n_equals (0, 0xbd4010e3);

  resin_arm64_writer_put_ldr_reg_reg_offset (&fixture->aw, ARM64_REG_D3,
      ARM64_REG_X7, 16);
  assert_output_n_equals (1, 0xfd4008e3);

  resin_arm64_writer_put_ldr_reg_reg_offset (&fixture->aw, ARM64_REG_Q3,
      ARM64_REG_X7, 16);
  assert_output_n_equals (2, 0x3dc004e3);
}

TESTCASE (ldur_reg_reg_offset)
{
  g_assert_true (resin_arm64_writer_put_ldur_reg_reg_offset (&fixture->aw,
      ARM64_REG_X3, ARM64_REG_X5, -8));
  assert_output_n_equals (0, 0xf85f80a3);

  g_assert_true (resin_arm64_writer_put_ldur_reg_reg_offset (&fixture->aw,
      ARM64_REG_W3, ARM64_REG_X5, -4));
  assert_output_n_equals (1, 0xb85fc0a3);

  g_assert_true (resin_arm64_writer_put_ldur_reg_reg_offset (&fixture->aw,
      ARM64_REG_X3, ARM64_REG_X5, 3));
  assert_output_n_equals (2, 0xf84030a3);

  g_assert_true (resin_arm64_writer_put_ldur_reg_reg_offset (&fixture->aw,
      ARM64_REG_X3, ARM64_REG_SP, -256));
  assert_output_n_equals (3, 0xf85003e3);

  g_assert_true (resin_arm64_writer_put_ldur_reg_reg_offset (&fixture->aw,
      ARM64_REG_W3, ARM64_REG_SP, 255));
  assert_output_n_equals (4, 0xb84ff3e3);

  g_assert_true (resin_arm64_writer_put_ldur_reg_reg_offset (&fixture->aw,
      ARM64_REG_D3, ARM64_REG_X7, -8));
  assert_output_n_equals (5, 0xfc5f80e3);

  g_assert_true (resin_arm64_writer_put_ldur_reg_reg_offset (&fixture->aw,
      ARM64_REG_S3, ARM64_REG_X7, 1));
  assert_output_n_equals (6, 0xbc4010e3);

  g_assert_true (resin_arm64_writer_put_ldur_reg_reg_offset (&fixture->aw,
      ARM64_REG_Q3, ARM64_REG_X7, -16));
  assert_output_n_equals (7, 0x3cdf00e3);

  g_assert_false (resin_arm64_writer_put_ldur_reg_reg_offset (&fixture->aw,
      ARM64_REG_X3, ARM64_REG_X5, 256));
  g_assert_false (resin_arm64_writer_put_ldur_reg_reg_offset (&fixture->aw,
      ARM64_REG_X3, ARM64_REG_X5, -257));
  g_assert_cmpuint (resin_arm64_writer_offset (&fixture->aw), ==,
      8 * sizeof (guint32));
}

TESTCASE (ldrsw_reg_reg_imm)
{
  resin_arm64_writer_put_ldrsw_reg_reg_offset (&fixture->aw, ARM64_REG_X3,
      ARM64_REG_X5, 16);
  assert_output_n_equals (0, 0xb98010a3);
}

TESTCASE (str_integer_reg_reg_imm)
{
  resin_arm64_writer_put_str_reg_reg_offset (&fixture->aw, ARM64_REG_X3,
      ARM64_REG_X5, 16);
  assert_output_n_equals (0, 0xf90008a3);

  resin_arm64_writer_put_str_reg_reg_offset (&fixture->aw, ARM64_REG_W3,
      ARM64_REG_X5, 16);
  assert_output_n_equals (1, 0xb90010a3);
}

TESTCASE (str_integer_reg_reg_imm_mode)
{
  resin_arm64_writer_put_str_reg_reg_offset_mode (&fixture->aw, ARM64_REG_X3,
      ARM64_REG_X5, 16, RESIN_INDEX_POST_ADJUST);
  assert_output_n_equals (0, 0xf80104a3);

  resin_arm64_writer_put_str_reg_reg_offset_mode (&fixture->aw, ARM64_REG_W3,
      ARM64_REG_X5, -16, RESIN_INDEX_PRE_ADJUST);
  assert_output_n_equals (1, 0xb81f0ca3);
}

TESTCASE (str_fp_reg_reg_imm)
{
  resin_arm64_writer_put_str_reg_reg_offset (&fixture->aw, ARM64_REG_S3,
      ARM64_REG_X7, 16);
  assert_output_n_equals (0, 0xbd0010e3);

  resin_arm64_writer_put_str_reg_reg_offset (&fixture->aw, ARM64_REG_D3,
      ARM64_REG_X7, 16);
  assert_output_n_equals (1, 0xfd0008e3);

  resin_arm64_writer_put_str_reg_reg_offset (&fixture->aw, ARM64_REG_Q3,
      ARM64_REG_X7, 16);
  assert_output_n_equals (2, 0x3d8004e3);
}

TESTCASE (mov_reg_reg)
{
  resin_arm64_writer_put_mov_reg_reg (&fixture->aw, ARM64_REG_X3, ARM64_REG_X5);
  assert_output_n_equals (0, 0xaa0503e3);

  resin_arm64_writer_put_mov_reg_reg (&fixture->aw, ARM64_REG_W3, ARM64_REG_W5);
  assert_output_n_equals (1, 0x2a0503e3);

  resin_arm64_writer_put_mov_reg_reg (&fixture->aw, ARM64_REG_X7, ARM64_REG_SP);
  assert_output_n_equals (2, 0x910003e7);

  resin_arm64_writer_put_mov_reg_reg (&fixture->aw, ARM64_REG_SP, ARM64_REG_X12);
  assert_output_n_equals (3, 0x9100019f);

  resin_arm64_writer_put_mov_reg_reg (&fixture->aw, ARM64_REG_X7, ARM64_REG_XZR);
  assert_output_n_equals (4, 0xaa1f03e7);
}

TESTCASE (uxtw_reg_reg)
{
  resin_arm64_writer_put_uxtw_reg_reg (&fixture->aw, ARM64_REG_X3, ARM64_REG_W5);
  assert_output_n_equals (0, 0xd3407ca3);

  resin_arm64_writer_put_uxtw_reg_reg (&fixture->aw, ARM64_REG_X7, ARM64_REG_W12);
  assert_output_n_equals (1, 0xd3407d87);
}

TESTCASE (add_reg_reg_imm)
{
  resin_arm64_writer_put_add_reg_reg_imm (&fixture->aw, ARM64_REG_X3,
      ARM64_REG_X5, 7);
  assert_output_n_equals (0, 0x91001ca3);

  resin_arm64_writer_put_add_reg_reg_imm (&fixture->aw, ARM64_REG_X7,
      ARM64_REG_X12, 16);
  assert_output_n_equals (1, 0x91004187);

  resin_arm64_writer_put_add_reg_reg_imm (&fixture->aw, ARM64_REG_W7,
      ARM64_REG_W12, 16);
  assert_output_n_equals (2, 0x11004187);
}

TESTCASE (sub_reg_reg_imm)
{
  resin_arm64_writer_put_sub_reg_reg_imm (&fixture->aw, ARM64_REG_X3,
      ARM64_REG_X5, 7);
  assert_output_n_equals (0, 0xd1001ca3);

  resin_arm64_writer_put_sub_reg_reg_imm (&fixture->aw, ARM64_REG_X7,
      ARM64_REG_X12, 16);
  assert_output_n_equals (1, 0xd1004187);

  resin_arm64_writer_put_sub_reg_reg_imm (&fixture->aw, ARM64_REG_W7,
      ARM64_REG_W12, 16);
  assert_output_n_equals (2, 0x51004187);
}

TESTCASE (sub_reg_reg_reg)
{
  resin_arm64_writer_put_sub_reg_reg_reg (&fixture->aw, ARM64_REG_X3,
      ARM64_REG_X5, ARM64_REG_X7);
  assert_output_n_equals (0, 0xcb0700a3);
}

TESTCASE (and_reg_reg_imm)
{
  resin_arm64_writer_put_and_reg_reg_imm (&fixture->aw, ARM64_REG_X3,
      ARM64_REG_X5, 63);
  assert_output_n_equals (0, 0x924014a3);
}

TESTCASE (and_reg_reg_neg_imm)
{
  resin_arm64_writer_put_and_reg_reg_imm (&fixture->aw, ARM64_REG_X0,
      ARM64_REG_X0, (guint64) -0x10);
  assert_output_n_equals (0, 0x927cec00);
}

TESTCASE (eor_reg_reg_reg)
{
  resin_arm64_writer_put_eor_reg_reg_reg (&fixture->aw, ARM64_REG_X3,
      ARM64_REG_X5, ARM64_REG_X7);
  assert_output_n_equals (0, 0xca0700a3);

  resin_arm64_writer_put_eor_reg_reg_reg (&fixture->aw, ARM64_REG_W3,
      ARM64_REG_W5, ARM64_REG_W7);
  assert_output_n_equals (1, 0x4a0700a3);
}

TESTCASE (eor_reg_reg_imm)
{
  resin_arm64_writer_put_eor_reg_reg_imm (&fixture->aw, ARM64_REG_X3,
      ARM64_REG_X5, 63);
  assert_output_n_equals (0, 0xd24014a3);

  resin_arm64_writer_put_eor_reg_reg_imm (&fixture->aw, ARM64_REG_W3,
      ARM64_REG_W5, 0xff);
  assert_output_n_equals (1, 0x52001ca3);

  resin_arm64_writer_put_eor_reg_reg_imm (&fixture->aw, ARM64_REG_X0,
      ARM64_REG_X0, G_GUINT64_CONSTANT (0xff00000000000000));
  assert_output_n_equals (2, 0xd2481c00);
}

TESTCASE (tst_reg_imm)
{
  resin_arm64_writer_put_tst_reg_imm (&fixture->aw, ARM64_REG_X3, 16383);
  assert_output_n_equals (0, 0xf240347f);

  resin_arm64_writer_put_tst_reg_imm (&fixture->aw, ARM64_REG_W7, 31);
  assert_output_n_equals (1, 0x720010ff);
}

TESTCASE (cmp_reg_reg)
{
  resin_arm64_writer_put_cmp_reg_reg (&fixture->aw, ARM64_REG_X3, ARM64_REG_X5);
  assert_output_n_equals (0, 0xeb05007f);
}

TESTCASE (mrs_reg_sysreg)
{
  g_assert_true (resin_arm64_writer_put_mrs (&fixture->aw, ARM64_REG_X0,
      RESIN_ARM64_SYSREG_TPIDR_EL0));
  assert_output_n_equals (0, 0xd53bd040);

  g_assert_true (resin_arm64_writer_put_mrs (&fixture->aw, ARM64_REG_X3,
      RESIN_ARM64_SYSREG_TPIDRRO_EL0));
  assert_output_n_equals (1, 0xd53bd063);

  g_assert_true (resin_arm64_writer_put_mrs (&fixture->aw, ARM64_REG_X0,
      RESIN_ARM64_SYSREG (3, 0, 13, 0, 4)));
  assert_output_n_equals (2, 0xd538d080);

  g_assert_true (resin_arm64_writer_put_mrs (&fixture->aw, ARM64_REG_X0,
      RESIN_ARM64_SYSREG (3, 4, 13, 0, 2)));
  assert_output_n_equals (3, 0xd53cd040);

  g_assert_true (resin_arm64_writer_put_mrs (&fixture->aw, ARM64_REG_X17,
      RESIN_ARM64_SYSREG (3, 0, 4, 1, 0)));
  assert_output_n_equals (4, 0xd5384111);
}

TESTCASE (reference_log)
{
  ResinArm64Writer * aw = &fixture->aw;
  ResinMetalArray log;

  resin_metal_array_init (&log, sizeof (ResinArm64Reference));
  aw->reference_log = &log;
  aw->pc = 0x10000;

  resin_arm64_writer_put_b_imm (aw, 0x20000);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X0, 0x123456789abc);
  resin_arm64_writer_put_ldr_reg_u64 (aw, ARM64_REG_X1, 0x42);
  resin_arm64_writer_put_cbz_reg_imm (aw, ARM64_REG_X2, 0x10100);
  resin_arm64_writer_put_cbz_reg_label (aw, ARM64_REG_X3, "beach");
  resin_arm64_writer_put_adrp_reg_address (aw, ARM64_REG_X4, 0x30000);
  resin_arm64_writer_put_label (aw, "beach");
  resin_arm64_writer_flush (aw);

  aw->reference_log = NULL;

  g_assert_cmpuint (log.length, ==, 5);
  assert_reference_equals (resin_metal_array_element_at (&log, 0),
      RESIN_ARM64_REFERENCE_PC_RELATIVE, 0x10000, 0x20000);
  assert_reference_equals (resin_metal_array_element_at (&log, 1),
      RESIN_ARM64_REFERENCE_PC_RELATIVE, 0x1000c, 0x10100);
  assert_reference_equals (resin_metal_array_element_at (&log, 2),
      RESIN_ARM64_REFERENCE_PC_RELATIVE, 0x10014, 0x30000);
  assert_reference_equals (resin_metal_array_element_at (&log, 3),
      RESIN_ARM64_REFERENCE_ADDRESS_LITERAL, 0x10018, 0x123456789abc);
  assert_reference_equals (resin_metal_array_element_at (&log, 4),
      RESIN_ARM64_REFERENCE_INTEGER_LITERAL, 0x10020, 0x42);

  g_assert_cmphex (*((guint64 *) ((guint8 *) fixture->output + 24)), ==,
      0x123456789abc);
  g_assert_cmphex (*((guint64 *) ((guint8 *) fixture->output + 32)), ==,
      0x42);

  resin_metal_array_free (&log);
}

static void
assert_reference_equals (const ResinArm64Reference * reference,
                         ResinArm64ReferenceKind kind,
                         ResinAddress pc,
                         ResinAddress target)
{
  g_assert_cmpuint (reference->kind, ==, kind);
  g_assert_cmphex (reference->pc, ==, pc);
  g_assert_cmphex (reference->target, ==, target);
}

TESTCASE (absolute_calls)
{
  ResinArm64Writer * aw = &fixture->aw;

  aw->pc = 0x10000;
  aw->call_addressing = RESIN_ARM64_ADDRESSING_ABSOLUTE;
  resin_arm64_writer_put_call_address_with_arguments (aw, 0x10100, 0);
  resin_arm64_writer_flush (aw);

  assert_output_n_equals (0, 0x58000040); /* ldr x0, #8 */
  assert_output_n_equals (1, 0xd63f0000); /* blr x0 */
  g_assert_cmphex (*((guint64 *) ((guint8 *) fixture->output + 8)), ==,
      0x10100);
}

TESTCASE (literal_pool)
{
  ResinArm64Writer * aw = &fixture->aw;
  guint64 pool[4] = { 0, };
  ResinMetalArray log;

  resin_metal_array_init (&log, sizeof (ResinArm64Reference));
  aw->reference_log = &log;
  aw->pc = 0x10000;
  aw->literal_pool = pool;
  aw->literal_pool_pc = 0x20000;

  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X0, 0x123456789abc);
  resin_arm64_writer_put_ldr_reg_u64 (aw, ARM64_REG_X1, 0x42);
  resin_arm64_writer_put_ldr_reg_address (aw, ARM64_REG_X2, 0x123456789abc);
  resin_arm64_writer_put_ldr_reg_u32 (aw, ARM64_REG_W3, 0x1337);
  resin_arm64_writer_flush (aw);

  aw->reference_log = NULL;

  g_assert_cmpuint (resin_arm64_writer_offset (aw), ==, 4 * sizeof (guint32));
  g_assert_cmphex (aw->pc, ==, 0x10010);
  assert_output_n_equals (0, 0x58080000); /* ldr x0, 0x20000 */
  assert_output_n_equals (1, 0x58080021); /* ldr x1, 0x20008 */
  assert_output_n_equals (2, 0x5807ffc2); /* ldr x2, 0x20000 */
  assert_output_n_equals (3, 0x18080023); /* ldr w3, 0x20010 */

  g_assert_cmphex (pool[0], ==, 0x123456789abc);
  g_assert_cmphex (pool[1], ==, 0x42);
  g_assert_cmphex (((guint32 *) pool)[4], ==, 0x1337);
  g_assert_true (aw->literal_pool == (guint8 *) pool + 20);
  g_assert_cmphex (aw->literal_pool_pc, ==, 0x20014);

  g_assert_cmpuint (log.length, ==, 7);
  assert_reference_equals (resin_metal_array_element_at (&log, 0),
      RESIN_ARM64_REFERENCE_PC_RELATIVE, 0x10000, 0x20000);
  assert_reference_equals (resin_metal_array_element_at (&log, 1),
      RESIN_ARM64_REFERENCE_ADDRESS_LITERAL, 0x20000, 0x123456789abc);
  assert_reference_equals (resin_metal_array_element_at (&log, 2),
      RESIN_ARM64_REFERENCE_PC_RELATIVE, 0x10004, 0x20008);
  assert_reference_equals (resin_metal_array_element_at (&log, 3),
      RESIN_ARM64_REFERENCE_INTEGER_LITERAL, 0x20008, 0x42);
  assert_reference_equals (resin_metal_array_element_at (&log, 4),
      RESIN_ARM64_REFERENCE_PC_RELATIVE, 0x10008, 0x20000);
  assert_reference_equals (resin_metal_array_element_at (&log, 5),
      RESIN_ARM64_REFERENCE_ADDRESS_LITERAL, 0x20000, 0x123456789abc);
  assert_reference_equals (resin_metal_array_element_at (&log, 6),
      RESIN_ARM64_REFERENCE_PC_RELATIVE, 0x1000c, 0x20010);

  resin_metal_array_free (&log);
}

TESTCASE (literal_pool_is_aligned)
{
  ResinArm64Writer * aw = &fixture->aw;
  guint64 pool[3] = { 0, };

  aw->pc = 0x10000;
  aw->literal_pool = (guint8 *) pool + 4;
  aw->literal_pool_pc = 0x20004;

  resin_arm64_writer_put_ldr_reg_u64 (aw, ARM64_REG_X0, 0x42);
  resin_arm64_writer_flush (aw);

  assert_output_n_equals (0, 0x58080040); /* ldr x0, 0x20008 */
  g_assert_cmphex (pool[0], ==, 0);
  g_assert_cmphex (pool[1], ==, 0x42);
  g_assert_true (aw->literal_pool == &pool[2]);
  g_assert_cmphex (aw->literal_pool_pc, ==, 0x20010);
}
