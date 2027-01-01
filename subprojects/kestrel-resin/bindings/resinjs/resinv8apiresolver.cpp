/*
 * Copyright (C) 2016-2025 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8apiresolver.h"

#include "resinv8enumeratecontext.h"
#include "resinv8macros.h"

#include <string.h>

#define RESINJS_MODULE_NAME ApiResolver

using namespace v8;

RESINJS_DECLARE_CONSTRUCTOR (resinjs_api_resolver_construct);
RESINJS_DECLARE_FUNCTION (resinjs_api_resolver_enumerate_matches)
static gboolean resin_emit_match (const ResinApiDetails * details,
    ResinV8EnumerateContext<ResinV8ApiResolver> * ec);

static const ResinV8Function resinjs_api_resolver_functions[] =
{
  { "enumerateMatches", resinjs_api_resolver_enumerate_matches },

  { NULL, NULL }
};

void
_resin_v8_api_resolver_init (ResinV8ApiResolver * self,
                           ResinV8Core * core,
                           Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto resolver = _resin_v8_create_class ("ApiResolver",
      resinjs_api_resolver_construct, scope, module, isolate);
  _resin_v8_class_add (resolver, resinjs_api_resolver_functions, module, isolate);
}

void
_resin_v8_api_resolver_realize (ResinV8ApiResolver * self)
{
  resin_v8_object_manager_init (&self->objects);
}

void
_resin_v8_api_resolver_dispose (ResinV8ApiResolver * self)
{
  resin_v8_object_manager_free (&self->objects);
}

void
_resin_v8_api_resolver_finalize (ResinV8ApiResolver * self)
{
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_api_resolver_construct)
{
  if (!info.IsConstructCall ())
  {
    _resin_v8_throw_ascii_literal (isolate,
        "use `new ApiResolver()` to create a new instance");
    return;
  }

  gchar * type;
  if (!_resin_v8_args_parse (args, "s", &type))
    return;

  ResinApiResolver * resolver;
  {
    ScriptUnlocker unlocker (core);

    resolver = resin_api_resolver_make (type);
  }

  g_free (type);

  if (resolver == NULL)
  {
    _resin_v8_throw_ascii_literal (isolate,
        "The specified ApiResolver is not available");
    return;
  }

  resin_v8_object_manager_add (&module->objects, wrapper, resolver, module);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_api_resolver_enumerate_matches,
                           ResinV8ApiResolverObject)
{
  gchar * query;
  if (!_resin_v8_args_parse (args, "s", &query))
    return;

  ResinV8EnumerateContext<ResinV8ApiResolver> ec (isolate, module);

  GError * error = NULL;
  resin_api_resolver_enumerate_matches (self->handle, query,
      (ResinFoundApiFunc) resin_emit_match, &ec, &error);

  g_free (query);

  if (_resin_v8_maybe_throw (isolate, &error))
    return;

  info.GetReturnValue ().Set (ec.End ());
}

static gboolean
resin_emit_match (const ResinApiDetails * details,
                ResinV8EnumerateContext<ResinV8ApiResolver> * ec)
{
  auto core = ec->parent->core;

  auto match = Object::New (core->isolate);
  _resin_v8_object_set_utf8 (match, "name", details->name, core);
  _resin_v8_object_set_pointer (match, "address", details->address, core);
  if (details->size != RESIN_API_SIZE_NONE)
    _resin_v8_object_set_uint (match, "size", details->size, core);

  return ec->Collect (match);
}
