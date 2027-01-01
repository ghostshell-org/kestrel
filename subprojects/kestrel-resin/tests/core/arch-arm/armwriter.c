/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "armwriter-fixture.c"

TESTLIST_BEGIN (armwriter)
  TESTENTRY (ldr_u32)
  TESTENTRY (ldr_pc_u32)
  TESTENTRY (literals_should_be_logged_by_kind)
  TESTENTRY (branch_imm_should_be_logged)
  TESTENTRY (absolute_call_addressing_should_load_target)
  TESTENTRY (put_address_should_be_logged)
  TESTENTRY (commit_literals_should_branch_over_pool)
  TESTENTRY (commit_literals_without_literals_should_be_noop)
  TESTENTRY (far_branch_should_not_touch_stack)
  TESTENTRY (far_call_should_not_touch_stack)
#ifdef HAVE_ARM
  TESTENTRY (ldr_in_large_block)
#endif
  TESTENTRY (nop)
  TESTENTRY (ldmia_with_rn_in_reglist)
  TESTENTRY (ldmia_with_rn_in_reglist_wb)
  TESTENTRY (vpush_range)
  TESTENTRY (vpop_range)
  TESTENTRY (ldrh_reg_reg_offset)
  TESTENTRY (mov_reg_reg_rrx)
  TESTENTRY (vldr_reg_reg_offset)
  TESTENTRY (mrc)
  TESTENTRY (rev_reg_reg)
TESTLIST_END ()

#ifdef HAVE_ARM
static void resin_emit_ldr_in_large_block (gpointer mem, gpointer user_data);
#endif

TESTCASE (ldr_u32)
{
  resin_arm_writer_put_ldr_reg_u32 (&fixture->aw, ARM_REG_R0, 0x1337);
  resin_arm_writer_put_ldr_reg_u32 (&fixture->aw, ARM_REG_R1, 0x1227);
  resin_arm_writer_put_ldr_reg_u32 (&fixture->aw, ARM_REG_R2, 0x1337);
  resin_arm_writer_flush (&fixture->aw);
  assert_output_n_equals (0, 0xe59f0004);
  assert_output_n_equals (1, 0xe59f1004);
  assert_output_n_equals (2, 0xe51f2004);
  g_assert_cmphex (fixture->output[3 + 0], ==, 0x1337);
  g_assert_cmphex (fixture->output[3 + 1], ==, 0x1227);
}

TESTCASE (ldr_pc_u32)
{
  resin_arm_writer_put_ldr_reg_u32 (&fixture->aw, ARM_REG_PC, 0xdeadbeef);
  resin_arm_writer_flush (&fixture->aw);
  assert_output_n_equals (0, 0xe51ff004);
  g_assert_cmphex (fixture->output[1 + 0], ==, 0xdeadbeef);
}

TESTCASE (literals_should_be_logged_by_kind)
{
  ResinAddress base = RESIN_ADDRESS (fixture->output);
  ResinMetalArray log;
  const ResinArmReference * r;

  resin_metal_array_init (&log, sizeof (ResinArmReference));
  fixture->aw.reference_log = &log;

  resin_arm_writer_put_ldr_reg_address (&fixture->aw, ARM_REG_R0, 0x1337);
  resin_arm_writer_put_ldr_reg_u32 (&fixture->aw, ARM_REG_R1, 0x1337);
  resin_arm_writer_put_ldr_reg_address (&fixture->aw, ARM_REG_R2, 0x1337);
  resin_arm_writer_flush (&fixture->aw);
  assert_output_n_equals (0, 0xe59f0004);
  assert_output_n_equals (1, 0xe59f1004);
  assert_output_n_equals (2, 0xe51f2004);
  g_assert_cmphex (fixture->output[3 + 0], ==, 0x1337);
  g_assert_cmphex (fixture->output[3 + 1], ==, 0x1337);

  g_assert_cmpuint (log.length, ==, 2);
  r = resin_metal_array_element_at (&log, 0);
  g_assert_cmpuint (r->kind, ==, RESIN_ARM_REFERENCE_ADDRESS_LITERAL);
  g_assert_cmphex (r->pc, ==, base + 12);
  g_assert_cmphex (r->target, ==, 0x1337);
  r = resin_metal_array_element_at (&log, 1);
  g_assert_cmpuint (r->kind, ==, RESIN_ARM_REFERENCE_INTEGER_LITERAL);
  g_assert_cmphex (r->pc, ==, base + 16);
  g_assert_cmphex (r->target, ==, 0x1337);

  resin_metal_array_free (&log);
}

TESTCASE (branch_imm_should_be_logged)
{
  ResinAddress base = RESIN_ADDRESS (fixture->output);
  ResinMetalArray log;
  const ResinArmReference * r;

  resin_metal_array_init (&log, sizeof (ResinArmReference));
  fixture->aw.reference_log = &log;

  resin_arm_writer_put_bl_imm (&fixture->aw, base + 0x100);
  resin_arm_writer_put_blx_imm (&fixture->aw, base + 0x102);
  resin_arm_writer_flush (&fixture->aw);

  g_assert_cmpuint (log.length, ==, 2);
  r = resin_metal_array_element_at (&log, 0);
  g_assert_cmpuint (r->kind, ==, RESIN_ARM_REFERENCE_PC_RELATIVE);
  g_assert_cmphex (r->pc, ==, base);
  g_assert_cmphex (r->target, ==, base + 0x100);
  r = resin_metal_array_element_at (&log, 1);
  g_assert_cmpuint (r->kind, ==, RESIN_ARM_REFERENCE_PC_RELATIVE);
  g_assert_cmphex (r->pc, ==, base + 4);
  g_assert_cmphex (r->target, ==, base + 0x103);

  resin_metal_array_free (&log);
}

TESTCASE (absolute_call_addressing_should_load_target)
{
  ResinAddress base = RESIN_ADDRESS (fixture->output);
  ResinMetalArray log;
  const ResinArmReference * r;

  resin_metal_array_init (&log, sizeof (ResinArmReference));
  fixture->aw.reference_log = &log;
  fixture->aw.call_addressing = RESIN_ARM_ADDRESSING_ABSOLUTE;

  resin_arm_writer_put_call_address_with_arguments (&fixture->aw, 0x10040,
      0);
  resin_arm_writer_put_nop (&fixture->aw);
  resin_arm_writer_flush (&fixture->aw);
  assert_output_n_equals (0, 0xe28fe000);
  assert_output_n_equals (1, 0xe59ff000);
  g_assert_cmphex (fixture->output[3], ==, 0x10040);

  g_assert_cmpuint (log.length, ==, 1);
  r = resin_metal_array_element_at (&log, 0);
  g_assert_cmpuint (r->kind, ==, RESIN_ARM_REFERENCE_ADDRESS_LITERAL);
  g_assert_cmphex (r->pc, ==, base + 12);
  g_assert_cmphex (r->target, ==, 0x10040);

  resin_metal_array_free (&log);
}

TESTCASE (put_address_should_be_logged)
{
  ResinAddress base = RESIN_ADDRESS (fixture->output);
  ResinMetalArray log;
  const ResinArmReference * r;

  resin_metal_array_init (&log, sizeof (ResinArmReference));
  fixture->aw.reference_log = &log;

  resin_arm_writer_put_nop (&fixture->aw);
  _resin_arm_writer_put_address (&fixture->aw, 0x10041);
  resin_arm_writer_flush (&fixture->aw);
  g_assert_cmphex (fixture->output[1], ==, 0x10041);

  g_assert_cmpuint (log.length, ==, 1);
  r = resin_metal_array_element_at (&log, 0);
  g_assert_cmpuint (r->kind, ==, RESIN_ARM_REFERENCE_ADDRESS_LITERAL);
  g_assert_cmphex (r->pc, ==, base + 4);
  g_assert_cmphex (r->target, ==, 0x10041);

  resin_metal_array_free (&log);
}

TESTCASE (commit_literals_should_branch_over_pool)
{
  resin_arm_writer_put_ldr_reg_u32 (&fixture->aw, ARM_REG_R0, 0x1337);
  resin_arm_writer_commit_literals (&fixture->aw);
  resin_arm_writer_put_nop (&fixture->aw);
  g_assert_true (resin_arm_writer_flush (&fixture->aw));

  g_assert_cmpuint (resin_arm_writer_offset (&fixture->aw), ==, 16);
  assert_output_n_equals (0, 0xe59f0000);
  assert_output_n_equals (1, 0xea000000);
  g_assert_cmphex (fixture->output[2], ==, 0x1337);
  assert_output_n_equals (3, 0xe1a00000);
}

TESTCASE (commit_literals_without_literals_should_be_noop)
{
  resin_arm_writer_commit_literals (&fixture->aw);
  g_assert_cmpuint (resin_arm_writer_offset (&fixture->aw), ==, 0);

  resin_arm_writer_put_ldr_reg_u32 (&fixture->aw, ARM_REG_R0, 0x1337);
  g_assert_true (resin_arm_writer_flush (&fixture->aw));
  resin_arm_writer_commit_literals (&fixture->aw);
  g_assert_cmpuint (resin_arm_writer_offset (&fixture->aw), ==, 8);
}

TESTCASE (far_branch_should_not_touch_stack)
{
  ResinAddress target = fixture->aw.pc + 0x4000000;

  resin_arm_writer_put_branch_address (&fixture->aw, target);
  resin_arm_writer_flush (&fixture->aw);
  assert_output_n_equals (0, 0xe51ff004);
  g_assert_cmphex (fixture->output[1 + 0], ==, (guint32) target);
}

TESTCASE (far_call_should_not_touch_stack)
{
  ResinAddress target = fixture->aw.pc + 0x4000000;

  resin_arm_writer_put_call_address_with_arguments (&fixture->aw, target, 0);
  resin_arm_writer_flush (&fixture->aw);
  assert_output_n_equals (0, 0xe28fe000);
  assert_output_n_equals (1, 0xe51ff004);
  g_assert_cmphex (fixture->output[2 + 0], ==, (guint32) target);
}

#ifdef HAVE_ARM

TESTCASE (ldr_in_large_block)
{
  const gsize code_size_in_pages = 2;
  gsize page_size, code_size;
  gpointer code;
  gint (* impl) (void);

  page_size = resin_query_page_size ();
  code_size = code_size_in_pages * page_size;
  code = resin_memory_allocate (NULL, code_size, page_size, RESIN_PAGE_RW);
  resin_memory_patch_code (code, code_size, resin_emit_ldr_in_large_block, code);

  impl = code;
  g_assert_cmpint (impl (), ==, 0x1337);

  resin_memory_free (code, code_size);
}

static void
resin_emit_ldr_in_large_block (gpointer mem,
                             gpointer user_data)
{
  gpointer code = user_data;
  ResinArmWriter aw;
  guint i;

  resin_arm_writer_init (&aw, mem);
  aw.pc = RESIN_ADDRESS (code);

  resin_arm_writer_put_ldr_reg_u32 (&aw, ARM_REG_R0, 0x1337);
  for (i = 0; i != 1024; i++)
    resin_arm_writer_put_nop (&aw);
  resin_arm_writer_put_bx_reg (&aw, ARM_REG_LR);

  resin_arm_writer_clear (&aw);
}

#endif

TESTCASE (nop)
{
  resin_arm_writer_put_nop (&fixture->aw);
  assert_output_equals (0xe1a00000); /* mov r0, r0 */
}

TESTCASE (ldmia_with_rn_in_reglist)
{
  ResinArmRegInfo ri;
  guint16 mask = 0;

  resin_arm_reg_describe (ARM_REG_R4, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R5, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R6, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R7, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R8, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R9, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R10, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R11, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R12, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_SP, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_PC, &ri);
  mask |= 1 << ri.index;

  resin_arm_writer_put_ldmia_reg_mask (&fixture->aw, ARM_REG_SP, mask);
  resin_arm_writer_flush (&fixture->aw);
  /* pop {r4, r5, r6, r7, r8, sb, sl, fp, ip, sp, pc} */
  assert_output_n_equals (0, 0xe89dbff0);
}

TESTCASE (ldmia_with_rn_in_reglist_wb)
{
  ResinArmRegInfo ri;
  guint16 mask = 0;

  resin_arm_reg_describe (ARM_REG_R4, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R5, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R6, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R7, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R8, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R9, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R10, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R11, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_R12, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_SP, &ri);
  mask |= 1 << ri.index;
  resin_arm_reg_describe (ARM_REG_PC, &ri);
  mask |= 1 << ri.index;

  resin_arm_writer_put_ldmia_reg_mask_wb (&fixture->aw, ARM_REG_SP, mask);
  resin_arm_writer_flush (&fixture->aw);
  /* pop {r4, r5, r6, r7, r8, sb, sl, fp, ip, sp, pc} */
  assert_output_n_equals (0, 0xe8bdbff0);
}

TESTCASE (vpush_range)
{
  resin_arm_writer_put_vpush_range (&fixture->aw, ARM_REG_Q8, ARM_REG_Q15);
  assert_output_n_equals (0, 0xed6d0b20);

  resin_arm_writer_put_vpush_range (&fixture->aw, ARM_REG_D0, ARM_REG_D15);
  assert_output_n_equals (1, 0xed2d0b20);

  resin_arm_writer_put_vpush_range (&fixture->aw, ARM_REG_D16, ARM_REG_D31);
  assert_output_n_equals (2, 0xed6d0b20);

  resin_arm_writer_put_vpush_range (&fixture->aw, ARM_REG_S0, ARM_REG_S31);
  assert_output_n_equals (3, 0xed2d0a20);
}

TESTCASE (ldrh_reg_reg_offset)
{
  resin_arm_writer_put_ldrh_reg_reg_offset (&fixture->aw, ARM_REG_R0,
      ARM_REG_R1, 2);
  assert_output_n_equals (0, 0xe1d100b2);

  resin_arm_writer_put_ldrh_reg_reg_offset (&fixture->aw, ARM_REG_R3,
      ARM_REG_R4, 0);
  assert_output_n_equals (1, 0xe1d430b0);

  resin_arm_writer_put_ldrh_reg_reg_offset (&fixture->aw, ARM_REG_R5,
      ARM_REG_R6, -18);
  assert_output_n_equals (2, 0xe15651b2);

  resin_arm_writer_put_ldrh_reg_reg_offset (&fixture->aw, ARM_REG_R7,
      ARM_REG_R8, 255);
  assert_output_n_equals (3, 0xe1d87fbf);

  g_assert_false (resin_arm_writer_put_ldrh_reg_reg_offset (&fixture->aw,
      ARM_REG_R0, ARM_REG_R1, 256));
}

TESTCASE (mov_reg_reg_rrx)
{
  resin_arm_writer_put_mov_reg_reg_shift (&fixture->aw, ARM_REG_R0, ARM_REG_R1,
      ARM_SFT_RRX, 0);
  assert_output_n_equals (0, 0xe1a00061);

  resin_arm_writer_put_mov_reg_reg_shift (&fixture->aw, ARM_REG_R2, ARM_REG_R2,
      ARM_SFT_RRX, 0);
  assert_output_n_equals (1, 0xe1a02062);
}

TESTCASE (vldr_reg_reg_offset)
{
  resin_arm_writer_put_vldr_reg_reg_offset (&fixture->aw, ARM_REG_S1,
      ARM_REG_R2, 4);
  assert_output_n_equals (0, 0xedd20a01);

  resin_arm_writer_put_vldr_reg_reg_offset (&fixture->aw, ARM_REG_D2,
      ARM_REG_R3, 8);
  assert_output_n_equals (1, 0xed932b02);

  resin_arm_writer_put_vldr_reg_reg_offset (&fixture->aw, ARM_REG_D3,
      ARM_REG_R4, -4);
  assert_output_n_equals (2, 0xed143b01);

  resin_arm_writer_put_vldr_reg_reg_offset (&fixture->aw, ARM_REG_D17,
      ARM_REG_R5, -8);
  assert_output_n_equals (3, 0xed551b02);
}

TESTCASE (vpop_range)
{
  resin_arm_writer_put_vpop_range (&fixture->aw, ARM_REG_Q8, ARM_REG_Q15);
  assert_output_n_equals (0, 0xecfd0b20);

  resin_arm_writer_put_vpop_range (&fixture->aw, ARM_REG_D0, ARM_REG_D15);
  assert_output_n_equals (1, 0xecbd0b20);

  resin_arm_writer_put_vpop_range (&fixture->aw, ARM_REG_D16, ARM_REG_D31);
  assert_output_n_equals (2, 0xecfd0b20);

  resin_arm_writer_put_vpop_range (&fixture->aw, ARM_REG_S0, ARM_REG_S31);
  assert_output_n_equals (3, 0xecbd0a20);
}

TESTCASE (mrc)
{
  resin_arm_writer_put_mrc (&fixture->aw, 15, 0, ARM_REG_R3, 13, 0, 3);
  assert_output_n_equals (0, 0xee1d3f70);

  resin_arm_writer_put_mrc (&fixture->aw, 15, 0, ARM_REG_LR, 13, 0, 3);
  assert_output_n_equals (1, 0xee1def70);

  resin_arm_writer_put_mrc (&fixture->aw, 15, 0, ARM_REG_R3, 13, 0, 4);
  assert_output_n_equals (2, 0xee1d3f90);
}

TESTCASE (rev_reg_reg)
{
  resin_arm_writer_put_rev_reg_reg (&fixture->aw, ARM_REG_R3, ARM_REG_R3);
  assert_output_n_equals (0, 0xe6bf3f33);

  resin_arm_writer_put_rev_reg_reg (&fixture->aw, ARM_REG_R9, ARM_REG_R11);
  assert_output_n_equals (1, 0xe6bf9f3b);
}
