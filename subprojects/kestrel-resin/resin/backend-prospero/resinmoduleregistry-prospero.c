/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinmoduleregistry-elf.h"

#include "resinmodule-elf.h"
#include "resinmodule-prospero.h"

#include <dlfcn.h>
#include <ps5/kernel.h>
#include <unistd.h>

#define RESIN_MAX_MODULE_PATH 1024
#define RESIN_MAX_REDIRECT_SIZE 16

typedef struct _ResinEnumerateModulesContext ResinEnumerateModulesContext;

struct _ResinEnumerateModulesContext
{
  ResinFoundModuleFunc func;
  gpointer user_data;
};

extern int kernel_dynlib_path (pid_t pid, uint32_t handle, char * buffer,
    size_t size);
extern int sceKernelLoadStartModule (const char * path, gsize argc,
    const void * argv, guint32 flags, const void * options, int * result);
extern int sceKernelStopUnloadModule (int handle, gsize argc,
    const void * argv, guint32 flags, const void * options, int * result);

static gboolean resin_emit_module (int handle, const ResinProsperoModuleInfo * info,
    gpointer user_data);
static const gchar * resin_query_module_path (int handle,
    const ResinProsperoModuleInfo * info, gchar * buffer);
static gpointer resin_create_module_handle (ResinNativeModule * module,
    gpointer user_data);

static void resin_compute_module_range (const ResinProsperoModuleInfo * info,
    ResinMemoryRange * range);

void
_resin_module_registry_enumerate_loaded_modules (ResinFoundModuleFunc func,
                                               gpointer user_data)
{
  ResinEnumerateModulesContext ctx;

  ctx.func = func;
  ctx.user_data = user_data;

  _resin_prospero_enumerate_modules (resin_emit_module, &ctx);
}

static gboolean
resin_emit_module (int handle,
                 const ResinProsperoModuleInfo * info,
                 gpointer user_data)
{
  ResinEnumerateModulesContext * ctx = user_data;
  gchar path[RESIN_MAX_MODULE_PATH];
  ResinMemoryRange range;
  ResinNativeModule * module;
  gboolean carry_on;

  resin_compute_module_range (info, &range);

  module = _resin_native_module_make (resin_query_module_path (handle, info, path),
      &range, resin_create_module_handle, NULL, NULL, (GDestroyNotify) dlclose);

  carry_on = ctx->func (RESIN_MODULE (module), ctx->user_data);

  g_object_unref (module);

  return carry_on;
}

static const gchar *
resin_query_module_path (int handle,
                       const ResinProsperoModuleInfo * info,
                       gchar * buffer)
{
  if (kernel_dynlib_path (getpid (), handle, buffer, RESIN_MAX_MODULE_PATH) != 0)
    return info->name;

  return buffer;
}

static gpointer
resin_create_module_handle (ResinNativeModule * module,
                          gpointer user_data)
{
  return dlopen (module->path, RTLD_LAZY);
}

void
_resin_module_registry_enumerate_rtld_notifiers (ResinFoundRtldNotifierFunc func,
                                               gpointer user_data)
{
  ResinRtldNotifierDetails notifier;

  notifier.point_cut = RESIN_POINT_LEAVE;

  notifier.location = RESIN_FUNCPTR_TO_POINTER (sceKernelLoadStartModule);
  resin_ensure_code_readable (notifier.location, RESIN_MAX_REDIRECT_SIZE);
  func (&notifier, user_data);

  notifier.location = RESIN_FUNCPTR_TO_POINTER (sceKernelStopUnloadModule);
  resin_ensure_code_readable (notifier.location, RESIN_MAX_REDIRECT_SIZE);
  func (&notifier, user_data);
}

void
_resin_module_registry_handle_rtld_notification (ResinSynchronizeModulesFunc sync,
                                               ResinInvocationContext * ic)
{
  sync ();
}

static void
resin_compute_module_range (const ResinProsperoModuleInfo * info,
                          ResinMemoryRange * range)
{
  ResinAddress lowest, highest;
  guint32 i;

  lowest = G_MAXUINT64;
  highest = 0;

  for (i = 0; i != info->num_segments; i++)
  {
    const ResinProsperoModuleSegment * segment = &info->segments[i];
    ResinAddress start = RESIN_ADDRESS (segment->base_address);

    lowest = MIN (lowest, start);
    highest = MAX (highest, start + segment->size);
  }

  range->base_address = lowest;
  range->size = highest - lowest;
}
