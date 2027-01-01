/*
 * Copyright (C) 2020-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_INSTRUCTION_H__
#define __RESIN_QUICK_INSTRUCTION_H__

#include "resinquickcore.h"

#include <capstone.h>

G_BEGIN_DECLS

typedef struct _ResinQuickInstruction ResinQuickInstruction;
typedef struct _ResinQuickInstructionValue ResinQuickInstructionValue;

struct _ResinQuickInstruction
{
  ResinQuickCore * core;

  csh capstone;

  JSClassID instruction_class;
};

struct _ResinQuickInstructionValue
{
  JSValue wrapper;
  const cs_insn * insn;
  gboolean owns_memory;
  gconstpointer target;
};

G_GNUC_INTERNAL void _resin_quick_instruction_init (ResinQuickInstruction * self,
    JSValue ns, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_instruction_dispose (
    ResinQuickInstruction * self);
G_GNUC_INTERNAL void _resin_quick_instruction_finalize (
    ResinQuickInstruction * self);

G_GNUC_INTERNAL JSValue _resin_quick_instruction_new (JSContext * ctx,
    const cs_insn * insn, gboolean is_owned, gconstpointer target, csh capstone,
    ResinQuickInstruction * parent, ResinQuickInstructionValue ** instruction);
G_GNUC_INTERNAL gboolean _resin_quick_instruction_get (JSContext * ctx,
    JSValue val, ResinQuickInstruction * parent,
    ResinQuickInstructionValue ** instruction);

G_END_DECLS

#endif
