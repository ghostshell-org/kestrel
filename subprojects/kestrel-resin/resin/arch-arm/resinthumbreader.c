/*
 * Copyright (C) 2015-2023 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinthumbreader.h"

#include "resinarmreader.h"

#include <capstone.h>

#define RESIN_BX_PC                0x4778
#define RESIN_B_BACK_TO_BX_PC      0xe7fd
#define RESIN_ADD_IP_PC            0x44fc
#define RESIN_BX_IP                0x4760
#define RESIN_MOV_IMM16_MASK       0xfbf0
#define RESIN_MOVW_IMM16           0xf240
#define RESIN_MOVT_IMM16           0xf2c0
#define RESIN_MOV_IMM16_RD_MASK    0x8f00
#define RESIN_MOV_IMM16_RD_IP      0x0c00

static gboolean resin_thumb_reader_try_decode_mov_ip (const guint16 * insn,
    guint16 opcode, guint32 * imm);

gpointer
resin_thumb_reader_try_get_relative_jump_target (gconstpointer address)
{
  gpointer result = NULL;
  cs_insn * insn;
  cs_arm_op * op;

  insn = resin_thumb_reader_disassemble_instruction_at (address);
  if (insn == NULL)
    return NULL;

  op = &insn->detail->arm.operands[0];
  if (insn->id == ARM_INS_B && op->type == ARM_OP_IMM)
    result = GSIZE_TO_POINTER (op->imm | 1);
  else if (insn->id == ARM_INS_BX && op->type == ARM_OP_IMM)
    result = GSIZE_TO_POINTER (op->imm);

  cs_free (insn, 1);

  return result;
}

gpointer
resin_thumb_reader_try_get_indirect_jump_target (gconstpointer address)
{
  const guint16 * code = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (address) & ~1);
  guint32 low, high, value;

  if (GUINT16_FROM_LE (code[0]) == RESIN_BX_PC &&
      GUINT16_FROM_LE (code[1]) == RESIN_B_BACK_TO_BX_PC)
  {
    return resin_arm_reader_try_get_indirect_jump_target (code + 2);
  }

  if (!resin_thumb_reader_try_decode_mov_ip (code, RESIN_MOVW_IMM16, &low) ||
      !resin_thumb_reader_try_decode_mov_ip (code + 2, RESIN_MOVT_IMM16, &high))
  {
    return NULL;
  }
  value = (high << 16) | low;

  if (GUINT16_FROM_LE (code[4]) == RESIN_BX_IP)
    return GSIZE_TO_POINTER (value);

  if (GUINT16_FROM_LE (code[4]) == RESIN_ADD_IP_PC &&
      GUINT16_FROM_LE (code[5]) == RESIN_BX_IP)
  {
    return GSIZE_TO_POINTER (GPOINTER_TO_SIZE (code) + 12 + value);
  }

  return NULL;
}

cs_insn *
resin_thumb_reader_disassemble_instruction_at (gconstpointer address)
{
  gconstpointer code = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (address) & ~1);
  csh capstone;
  cs_insn * insn = NULL;

  cs_arch_register_arm ();
  cs_open (CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_V8, &capstone);
  cs_option (capstone, CS_OPT_DETAIL, CS_OPT_ON);

  cs_disasm (capstone, code, 16, GPOINTER_TO_SIZE (code), 1, &insn);

  cs_close (&capstone);

  return insn;
}

static gboolean
resin_thumb_reader_try_decode_mov_ip (const guint16 * insn,
                                    guint16 opcode,
                                    guint32 * imm)
{
  guint16 first, second;

  first = GUINT16_FROM_LE (insn[0]);
  second = GUINT16_FROM_LE (insn[1]);

  if ((first & RESIN_MOV_IMM16_MASK) != opcode ||
      (second & RESIN_MOV_IMM16_RD_MASK) != RESIN_MOV_IMM16_RD_IP)
  {
    return FALSE;
  }

  *imm = ((first & 0xf) << 12) | ((first & 0x400) << 1) |
      ((second & 0x7000) >> 4) | (second & 0xff);

  return TRUE;
}
