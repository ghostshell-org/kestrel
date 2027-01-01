/*
 * Copyright (C) 2009 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_X86_READER_H__
#define __RESIN_X86_READER_H__

#include "resindefs.h"

#include <capstone.h>

G_BEGIN_DECLS

RESIN_API guint resin_x86_reader_insn_length (guint8 * code);
RESIN_API gboolean resin_x86_reader_insn_is_jcc (const cs_insn * insn);
RESIN_API gboolean resin_x86_reader_insn_is_far_branch (const cs_insn * insn);

RESIN_API gpointer resin_x86_reader_find_next_call_target (gconstpointer address);
RESIN_API gpointer resin_x86_reader_try_get_relative_call_target (
    gconstpointer address);
RESIN_API gpointer resin_x86_reader_try_get_relative_jump_target (
    gconstpointer address);
RESIN_API gpointer resin_x86_reader_try_get_indirect_jump_target (
    gconstpointer address);
RESIN_API cs_insn * resin_x86_reader_disassemble_instruction_at (
    gconstpointer address);

G_END_DECLS

#endif
