/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickcoderelocator.h"

#include "resinquickmacros.h"

static ResinQuickCodeRelocator * resinjs_get_parent_module (ResinQuickCore * core);

#include "resinquickcoderelocator.inc"

void
_resin_quick_code_relocator_init (ResinQuickCodeRelocator * self,
                                JSValue ns,
                                ResinQuickCodeWriter * writer,
                                ResinQuickInstruction * instruction,
                                ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue proto, ctor;

  self->writer = writer;
  self->instruction = instruction;
  self->core = core;

  _resin_quick_core_store_module_data (core, "code-relocator", self);

#include "resinquickcoderelocator-init.inc"
}

void
_resin_quick_code_relocator_dispose (ResinQuickCodeRelocator * self)
{
  JSContext * ctx = self->core->ctx;

#include "resinquickcoderelocator-dispose.inc"
}

void
_resin_quick_code_relocator_finalize (ResinQuickCodeRelocator * self)
{
}

static ResinQuickCodeRelocator *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "code-relocator");
}
