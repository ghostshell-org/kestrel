/*
 * Copyright (C) 2020 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickcodewriter.h"

#include "resinquickmacros.h"

static ResinQuickCodeWriter * resinjs_get_parent_module (ResinQuickCore * core);

#include "resinquickcodewriter.inc"

void
_resin_quick_code_writer_init (ResinQuickCodeWriter * self,
                             JSValue ns,
                             ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue proto, ctor;

  self->core = core;

  _resin_quick_core_store_module_data (core, "code-writer", self);

#include "resinquickcodewriter-init.inc"
}

void
_resin_quick_code_writer_dispose (ResinQuickCodeWriter * self)
{
  JSContext * ctx = self->core->ctx;

#include "resinquickcodewriter-dispose.inc"
}

void
_resin_quick_code_writer_finalize (ResinQuickCodeWriter * self)
{
}

static ResinQuickCodeWriter *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "code-writer");
}
