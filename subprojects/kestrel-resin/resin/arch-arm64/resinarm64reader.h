/*
 * Copyright (C) 2015-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_ARM64_READER_H__
#define __RESIN_ARM64_READER_H__

#include "resindefs.h"

#include <capstone.h>

G_BEGIN_DECLS

RESIN_API gpointer resin_arm64_reader_find_next_bl_target (gconstpointer address);
RESIN_API gpointer resin_arm64_reader_try_get_relative_jump_target (
    gconstpointer address);
RESIN_API gpointer resin_arm64_reader_try_get_indirect_jump_target (
    gconstpointer address);
RESIN_API cs_insn * resin_arm64_reader_disassemble_instruction_at (
    gconstpointer address);

G_END_DECLS

#endif
