/*
 * Copyright (C) 2024 Francesco Tamagni <mrmacete@protonmail.ch>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8cloak.h"

#include "resinv8macros.h"

#include <resin/resincloak.h>

#define RESINJS_MODULE_NAME Cloak

using namespace v8;

RESINJS_DECLARE_FUNCTION (resinjs_cloak_add_thread)
RESINJS_DECLARE_FUNCTION (resinjs_cloak_remove_thread)
RESINJS_DECLARE_FUNCTION (resinjs_cloak_has_thread)

RESINJS_DECLARE_FUNCTION (resinjs_cloak_add_range)
RESINJS_DECLARE_FUNCTION (resinjs_cloak_remove_range)
RESINJS_DECLARE_FUNCTION (resinjs_cloak_has_range_containing)
RESINJS_DECLARE_FUNCTION (resinjs_cloak_clip_range)

RESINJS_DECLARE_FUNCTION (resinjs_cloak_add_file_descriptor)
RESINJS_DECLARE_FUNCTION (resinjs_cloak_remove_file_descriptor)
RESINJS_DECLARE_FUNCTION (resinjs_cloak_has_file_descriptor)

static const ResinV8Function resinjs_cloak_functions[] =
{
  { "addThread", resinjs_cloak_add_thread },
  { "removeThread", resinjs_cloak_remove_thread },
  { "hasThread", resinjs_cloak_has_thread },

  { "_addRange", resinjs_cloak_add_range },
  { "_removeRange", resinjs_cloak_remove_range },
  { "hasRangeContaining", resinjs_cloak_has_range_containing },
  { "_clipRange", resinjs_cloak_clip_range },

  { "addFileDescriptor", resinjs_cloak_add_file_descriptor },
  { "removeFileDescriptor", resinjs_cloak_remove_file_descriptor },
  { "hasFileDescriptor", resinjs_cloak_has_file_descriptor },

  { NULL, NULL }
};

void
_resin_v8_cloak_init (ResinV8Cloak * self,
                    ResinV8Core * core,
                    Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto cloak = _resin_v8_create_module ("Cloak", scope, isolate);
  _resin_v8_module_add (module, cloak, resinjs_cloak_functions, isolate);
}

void
_resin_v8_cloak_realize (ResinV8Cloak * self)
{
}

void
_resin_v8_cloak_dispose (ResinV8Cloak * self)
{
}

void
_resin_v8_cloak_finalize (ResinV8Cloak * self)
{
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_add_thread)
{
  ResinThreadId thread_id;
  if (!_resin_v8_args_parse (args, "Z", &thread_id))
    return;

  resin_cloak_add_thread (thread_id);
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_remove_thread)
{
  ResinThreadId thread_id;
  if (!_resin_v8_args_parse (args, "Z", &thread_id))
    return;

  resin_cloak_remove_thread (thread_id);
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_has_thread)
{
  ResinThreadId thread_id;
  if (!_resin_v8_args_parse (args, "Z", &thread_id))
    return;

  info.GetReturnValue ().Set ((bool) resin_cloak_has_thread (thread_id));
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_add_range)
{
  gpointer address;
  gsize size;
  if (!_resin_v8_args_parse (args, "pZ", &address, &size))
    return;

  ResinMemoryRange range;
  range.base_address = RESIN_ADDRESS (address);
  range.size = size;

  resin_cloak_add_range (&range);
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_remove_range)
{
  gpointer address;
  gsize size;
  if (!_resin_v8_args_parse (args, "pZ", &address, &size))
    return;

  ResinMemoryRange range;
  range.base_address = RESIN_ADDRESS (address);
  range.size = size;

  resin_cloak_remove_range (&range);
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_has_range_containing)
{
  gpointer address;
  if (!_resin_v8_args_parse (args, "p", &address))
    return;

  info.GetReturnValue ().Set ((bool) resin_cloak_has_range_containing (
      RESIN_ADDRESS (address)));
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_clip_range)
{
  gpointer address;
  gsize size;
  if (!_resin_v8_args_parse (args, "pZ", &address, &size))
    return;

  ResinMemoryRange range;
  range.base_address = RESIN_ADDRESS (address);
  range.size = size;

  auto context = isolate->GetCurrentContext ();

  GArray * visible = resin_cloak_clip_range (&range);
  if (visible == NULL)
  {
    info.GetReturnValue ().SetNull ();
    return;
  }

  auto result = Array::New (isolate, visible->len);
  for (guint i = 0; i != visible->len; i++)
  {
    auto r = &g_array_index (visible, ResinMemoryRange, i);
    auto obj = Object::New (isolate);
    _resin_v8_object_set_pointer (obj, "base", r->base_address, core);
    _resin_v8_object_set_uint (obj, "size", r->size, core);
    result->Set (context, i, obj).Check ();
  }

  info.GetReturnValue ().Set (result);
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_add_file_descriptor)
{
  gint fd;
  if (!_resin_v8_args_parse (args, "i", &fd))
    return;

  resin_cloak_add_file_descriptor (fd);
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_remove_file_descriptor)
{
  gint fd;
  if (!_resin_v8_args_parse (args, "i", &fd))
    return;

  resin_cloak_remove_file_descriptor (fd);
}

RESINJS_DEFINE_FUNCTION (resinjs_cloak_has_file_descriptor)
{
  gint fd;
  if (!_resin_v8_args_parse (args, "i", &fd))
    return;

  info.GetReturnValue ().Set ((bool) resin_cloak_has_file_descriptor (fd));
}
