#if defined (HAVE_TVOS) || defined (HAVE_WATCHOS)
# include <Availability.h>
# undef __TVOS_PROHIBITED
# define __TVOS_PROHIBITED
# undef __WATCHOS_PROHIBITED
# define __WATCHOS_PROHIBITED
#endif

#include "kestrel-gadget.h"

#include "kestrel-base.h"

#import <Foundation/Foundation.h>
#include <resin/resindarwin.h>
#include <mach-o/loader.h>
#include <objc/runtime.h>
#include <pthread.h>

static void kestrel_on_breakpoints_steal_attempt (ResinInvocationContext * ic, gpointer user_data);

static ResinInvocationListener * kestrel_dont_steal_my_breakpoints;

gchar *
kestrel_gadget_environment_detect_bundle_id (void)
{
  @autoreleasepool
  {
    NSString * identifier = NSBundle.mainBundle.bundleIdentifier;
    return g_strdup (identifier.UTF8String);
  }
}

gchar *
kestrel_gadget_environment_detect_bundle_name (void)
{
  @autoreleasepool
  {
    NSString * name = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleName"];
    return g_strdup (name.UTF8String);
  }
}

gchar *
kestrel_gadget_environment_detect_documents_dir (void)
{
#if defined (HAVE_IOS) || defined (HAVE_TVOS) || defined (HAVE_XROS)
  @autoreleasepool
  {
    NSArray<NSString *> * paths = NSSearchPathForDirectoriesInDomains (NSDocumentDirectory, NSUserDomainMask, YES);
    NSString * first = paths.firstObject;
    return g_strdup (first.UTF8String);
  }
#else
  return NULL;
#endif
}

gboolean
kestrel_gadget_environment_has_objc_class (const gchar * name)
{
  return objc_getClass (name) != NULL;
}

void
kestrel_gadget_environment_set_thread_name (const gchar * name)
{
  /* For now only implemented on i/macOS as Fruity.Injector relies on it there. */
  pthread_setname_np (name);
}

void
kestrel_gadget_environment_detect_darwin_location_fields (ResinAddress our_address, gchar ** executable_name, gchar ** our_path,
    ResinMemoryRange ** our_range)
{
  mach_port_t task;
  ResinDarwinModuleResolver * resolver;
  GPtrArray * modules;
  guint i;

  task = mach_task_self ();

  resolver = resin_darwin_module_resolver_new (task, NULL);
  if (resolver == NULL)
    return;

  resin_darwin_module_resolver_fetch_modules (resolver, &modules, NULL);

  for (i = 0; i != modules->len; i++)
  {
    ResinModule * module;
    const ResinMemoryRange * range;

    module = g_ptr_array_index (modules, i);
    range = resin_module_get_range (module);

    if (*executable_name == NULL)
    {
      resin_mach_header_t * header = GSIZE_TO_POINTER (range->base_address);
      if (header->filetype == MH_EXECUTE)
        *executable_name = g_strdup (resin_module_get_name (module));
    }

    if (our_address >= range->base_address && our_address < range->base_address + range->size)
    {
      if (*our_path == NULL)
        *our_path = g_strdup (resin_module_get_path (module));

      if (*our_range == NULL)
        *our_range = resin_memory_range_copy (range);
    }

    if (*executable_name != NULL && *our_path != NULL && *our_range != NULL)
      break;
  }

  g_ptr_array_unref (modules);

  g_object_unref (resolver);
}

void
kestrel_gadget_environment_ensure_debugger_breakpoints_only (void)
{
  task_set_exception_ports (
      mach_task_self (),
      EXC_MASK_ALL & ~EXC_MASK_BREAKPOINT,
      MACH_PORT_NULL,
      EXCEPTION_DEFAULT,
      THREAD_STATE_NONE
  );

  if (resin_process_get_code_signing_policy () == RESIN_CODE_SIGNING_OPTIONAL &&
      kestrel_dont_steal_my_breakpoints == NULL &&
      resin_darwin_is_debugger_mapping_enforced ())
  {
    gpointer exceptions_set, exceptions_swap;
    ResinInterceptor * interceptor;

    exceptions_set = &task_set_exception_ports;
    exceptions_swap = &task_swap_exception_ports;

    kestrel_dont_steal_my_breakpoints = resin_make_call_listener (kestrel_on_breakpoints_steal_attempt,
      NULL, NULL, NULL);

    interceptor = resin_interceptor_obtain ();

    resin_interceptor_attach (interceptor, exceptions_set, kestrel_dont_steal_my_breakpoints, NULL);
    resin_interceptor_attach (interceptor, exceptions_swap, kestrel_dont_steal_my_breakpoints, NULL);

    g_object_unref (interceptor);
  }
}

void
kestrel_gadget_environment_allow_stolen_breakpoints (void)
{
  ResinInterceptor * interceptor;

  if (kestrel_dont_steal_my_breakpoints == NULL)
    return;

  interceptor = resin_interceptor_obtain ();

  resin_interceptor_detach (interceptor, kestrel_dont_steal_my_breakpoints);

  g_object_unref (kestrel_dont_steal_my_breakpoints);
  kestrel_dont_steal_my_breakpoints = NULL;

  g_object_unref (interceptor);
}

static void
kestrel_on_breakpoints_steal_attempt (ResinInvocationContext * ic, gpointer user_data)
{
  exception_mask_t exception_mask;

  exception_mask = GPOINTER_TO_SIZE (resin_invocation_context_get_nth_argument (ic, 1));
  exception_mask &= ~EXC_MASK_BREAKPOINT;
  resin_invocation_context_replace_nth_argument (ic, 1, GSIZE_TO_POINTER (exception_mask));
}

void
kestrel_gadget_environment_break_and_resume (void)
{
#ifdef HAVE_ARM64
  asm volatile (
      "mov x1, #1337\n\t"
      "mov x2, #1337\n\t"
      "mov x3, %0\n\t"
      "brk #1337\n\t"
      :
      : "r" ((gsize) KESTREL_GADGET_BREAKPOINT_ACTION_RESUME)
      : "x1", "x2", "x3"
  );
#else
  g_assert_not_reached ();
#endif
}

void
kestrel_gadget_environment_break_and_detach (void)
{
#ifdef HAVE_ARM64
  asm volatile (
      "mov x1, #1337\n\t"
      "mov x2, #1337\n\t"
      "mov x3, %0\n\t"
      "brk #1337\n\t"
      :
      : "r" ((gsize) KESTREL_GADGET_BREAKPOINT_ACTION_DETACH)
      : "x1", "x2", "x3"
  );
#else
  g_assert_not_reached ();
#endif
}
