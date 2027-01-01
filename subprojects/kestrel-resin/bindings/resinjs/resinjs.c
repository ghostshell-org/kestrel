/*
 * Copyright (C) 2018-2019 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinjs.h"

#include "resinscriptbackend.h"

void
resinjs_prepare_to_fork (void)
{
  resin_script_scheduler_stop (resin_script_backend_get_scheduler ());
}

void
resinjs_recover_from_fork_in_parent (void)
{
  resin_script_scheduler_start (resin_script_backend_get_scheduler ());
}

void
resinjs_recover_from_fork_in_child (void)
{
  resin_script_scheduler_start (resin_script_backend_get_scheduler ());
}
