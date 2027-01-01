/*
 * To build, set up your Release configuration like this:
 *
 * [Runtime Library]
 * Multi-threaded (/MT)
 *
 * Visit https://kestrel.re to learn more about Kestrel.
 */

#include "kestrel-resin.h"

#include <windows.h>

typedef struct _ExampleListenerData ExampleListenerData;
typedef enum _ExampleHookId ExampleHookId;

struct _ExampleListenerData
{
  guint num_calls;
};

enum _ExampleHookId
{
  EXAMPLE_HOOK_MESSAGE_BEEP,
  EXAMPLE_HOOK_SLEEP
};

static void example_listener_on_enter (ResinInvocationContext * ic, gpointer user_data);
static void example_listener_on_leave (ResinInvocationContext * ic, gpointer user_data);

int
main (int argc,
      char * argv[])
{
  ResinInterceptor * interceptor;
  ExampleListenerData * data;
  ResinInvocationListener * listener;
  ResinModule * user32, * kernel32;
  ResinAttachOptions beep_options = { 0, }, sleep_options = { 0, };

  resin_init_embedded ();

  interceptor = resin_interceptor_obtain ();

  data = g_new0 (ExampleListenerData, 1);
  listener = resin_make_call_listener (example_listener_on_enter, example_listener_on_leave, data, g_free);

  user32 = resin_process_find_module_by_name ("user32.dll");
  kernel32 = resin_process_find_module_by_name ("kernel32.dll");

  resin_interceptor_begin_transaction (interceptor);
  beep_options.listener_function_data =
      GSIZE_TO_POINTER (EXAMPLE_HOOK_MESSAGE_BEEP);
  resin_interceptor_attach (interceptor,
      GSIZE_TO_POINTER (resin_module_find_export_by_name (user32, "MessageBeep")),
      listener,
      &beep_options);
  sleep_options.listener_function_data = GSIZE_TO_POINTER (EXAMPLE_HOOK_SLEEP);
  resin_interceptor_attach (interceptor,
      GSIZE_TO_POINTER (resin_module_find_export_by_name (kernel32, "Sleep")),
      listener,
      &sleep_options);
  resin_interceptor_end_transaction (interceptor);

  MessageBeep (MB_ICONINFORMATION);
  Sleep (1);

  g_print ("[*] listener got %u calls\n", data->num_calls);

  resin_interceptor_detach (interceptor, listener);

  MessageBeep (MB_ICONINFORMATION);
  Sleep (1);

  g_print ("[*] listener still has %u calls\n", data->num_calls);

  g_object_unref (kernel32);
  g_object_unref (user32);
  g_object_unref (listener);
  g_object_unref (interceptor);

  resin_deinit_embedded ();

  return 0;
}

static void
example_listener_on_enter (ResinInvocationContext * ic,
                           gpointer user_data)
{
  ExampleListenerData * data = user_data;
  ExampleHookId hook_id;

  hook_id = RESIN_IC_GET_FUNC_DATA (ic, ExampleHookId);

  switch (hook_id)
  {
    case EXAMPLE_HOOK_MESSAGE_BEEP:
      g_print ("[*] MessageBeep(%u)\n", GPOINTER_TO_UINT (resin_invocation_context_get_nth_argument (ic, 0)));
      break;
    case EXAMPLE_HOOK_SLEEP:
      g_print ("[*] Sleep(%u)\n", GPOINTER_TO_UINT (resin_invocation_context_get_nth_argument (ic, 0)));
      break;
  }

  data->num_calls++;
}

static void
example_listener_on_leave (ResinInvocationContext * ic,
                           gpointer user_data)
{
}
