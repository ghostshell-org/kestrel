/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_QUICK_CODE_RELOCATOR_H__
#define __RESIN_QUICK_CODE_RELOCATOR_H__

#include "resinquickcodewriter.h"
#include "resinquickinstruction.h"

G_BEGIN_DECLS

typedef struct _ResinQuickCodeRelocator ResinQuickCodeRelocator;

struct _ResinQuickCodeRelocator
{
  ResinQuickCodeWriter * writer;
  ResinQuickInstruction * instruction;
  ResinQuickCore * core;

#include "resinquickcoderelocator-fields.inc"
};

G_GNUC_INTERNAL void _resin_quick_code_relocator_init (
    ResinQuickCodeRelocator * self, JSValue ns, ResinQuickCodeWriter * writer,
    ResinQuickInstruction * instruction, ResinQuickCore * core);
G_GNUC_INTERNAL void _resin_quick_code_relocator_dispose (
    ResinQuickCodeRelocator * self);
G_GNUC_INTERNAL void _resin_quick_code_relocator_finalize (
    ResinQuickCodeRelocator * self);

#include "resinquickcoderelocator-methods.inc"

G_END_DECLS

#endif
