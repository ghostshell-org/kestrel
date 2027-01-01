#include "kestrel-agent.h"

#include "kestrel-base.h"
#include "kestrel-payload.h"

#ifdef HAVE_ANDROID
# include <jni.h>
# if __ANDROID_API__ < __ANDROID_API_L__
#  include <signal.h>
# endif
#endif
#if defined (HAVE_GIOAPPLE)
# include <gioapple.h>
#elif defined (HAVE_GIOOPENSSL)
# include <gioopenssl.h>
#endif
#ifdef HAVE_PROSPERO
# include "kestrel-prospero.h"
# include <unistd.h>
#endif

#ifdef HAVE_PROSPERO

KestrelProsperoAgentArgs kestrel_prospero_agent_args = { .fifo_fd = -1 };

int
main (int argc, char * argv[], char * envp[])
{
  KestrelProsperoAgentArgs * args = &kestrel_prospero_agent_args;
  KestrelProsperoInjectorState injector_state;
  guint8 hello_byte = KESTREL_PROSPERO_HELLO_BYTE;
  KestrelUnloadPolicy unload_policy = KESTREL_UNLOAD_POLICY_IMMEDIATE;
  guint8 policy_byte;
  guint32 worker_id;

  injector_state.fifo_fd = args->fifo_fd;
  injector_state.agent_ctrlfd = args->agent_ctrlfd;
  injector_state.mapped_range = &args->mapped_range;

  write (injector_state.fifo_fd, &hello_byte, sizeof (hello_byte));

  kestrel_agent_main (GSIZE_TO_POINTER (args->agent_parameters), &unload_policy, &injector_state);

  policy_byte = unload_policy;
  worker_id = resin_process_get_current_thread_id ();

  write (injector_state.fifo_fd, &policy_byte, sizeof (policy_byte));
  write (injector_state.fifo_fd, &worker_id, sizeof (worker_id));
  close (injector_state.fifo_fd);

  return 0;
}

#endif


#ifdef HAVE_WINDOWS
#include <winternl.h>
#include <windows.h>

#if !defined (NtCurrentPeb)
# define NtCurrentPeb() (NtCurrentTeb ()->ProcessEnvironmentBlock)
#endif

typedef struct _KESTREL_LDR_DATA_TABLE_ENTRY
{
  LIST_ENTRY InLoadOrderLinks;
  LIST_ENTRY InMemoryOrderLinks;
  LIST_ENTRY InInitializationOrderLinks;
  PVOID DllBase;
  PVOID EntryPoint;
  ULONG SizeOfImage;
  UNICODE_STRING FullDllName;
  UNICODE_STRING BaseDllName;
} KESTREL_LDR_DATA_TABLE_ENTRY, *PKESTREL_LDR_DATA_TABLE_ENTRY;

typedef struct _KESTREL_PEB_LDR_DATA
{
  ULONG Length;
  BOOLEAN Initialized;
  PVOID SsHandle;
  LIST_ENTRY InLoadOrderModuleList;
  LIST_ENTRY InMemoryOrderModuleList;
  LIST_ENTRY InInitializationOrderModuleList;
} KESTREL_PEB_LDR_DATA, *PKESTREL_PEB_LDR_DATA;

static void
kestrel_unlink_list_entry (PLIST_ENTRY entry)
{
  entry->Flink->Blink = entry->Blink;
  entry->Blink->Flink = entry->Flink;
}

/* Remove our DLL from the PEB loader lists so module enumeration
 * (Toolhelp/EnumProcessModules/PEB walks) no longer sees us. */
void
kestrel_agent_hide_from_loader (void)
{
  HMODULE self_module = NULL;
  PPEB peb;
  PKESTREL_PEB_LDR_DATA ldr;
  PLIST_ENTRY head, current;

  if (!GetModuleHandleExW (GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
      (LPCWSTR) &kestrel_agent_hide_from_loader, &self_module))
    return;

  peb = NtCurrentPeb ();
  if (peb == NULL || peb->Ldr == NULL)
    return;

  ldr = (PKESTREL_PEB_LDR_DATA) peb->Ldr;
  head = &ldr->InLoadOrderModuleList;
  current = head->Flink;
  while (current != head)
  {
    PLIST_ENTRY next = current->Flink;
    PKESTREL_LDR_DATA_TABLE_ENTRY entry = CONTAINING_RECORD (current, KESTREL_LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
    if ((HMODULE) entry->DllBase == self_module)
    {
      kestrel_unlink_list_entry (&entry->InLoadOrderLinks);
      kestrel_unlink_list_entry (&entry->InMemoryOrderLinks);
      kestrel_unlink_list_entry (&entry->InInitializationOrderLinks);
      break;
    }
    current = next;
  }
}

#endif

void
_kestrel_agent_environment_init (void)
{
#ifdef HAVE_MUSL
  static gboolean been_here = FALSE;

  if (been_here)
    return;
  been_here = TRUE;
#endif

#ifdef _MSC_VER
  kestrel_libc_shim_init ();
#endif
  gio_init ();

  g_thread_set_garbage_handler (_kestrel_agent_on_pending_thread_garbage, NULL);

#if defined (HAVE_GIOAPPLE)
  g_io_module_apple_register ();
#elif defined (HAVE_GIOOPENSSL)
  g_io_module_openssl_register ();
#endif

  resin_script_backend_get_type (); /* Warm up */
  kestrel_error_quark (); /* Initialize early so GDBus will pick it up */

#if defined (HAVE_ANDROID) && __ANDROID_API__ < __ANDROID_API_L__
  /*
   * We might be holding the dynamic linker's lock, so force-initialize
   * our bsd_signal() wrapper on this thread.
   */
  bsd_signal (G_MAXINT32, SIG_DFL);
#endif
}

void
_kestrel_agent_environment_deinit (void)
{
#ifndef HAVE_MUSL
  kestrel_libc_shim_prepare_to_deinit ();

  resin_shutdown ();
  gio_shutdown ();
  glib_shutdown ();

  gio_deinit ();

  kestrel_run_atexit_handlers ();

# if defined (_MSC_VER) || defined (HAVE_DARWIN)
  kestrel_libc_shim_deinit ();
# endif
#endif
}

#ifdef HAVE_ANDROID

jint
JNI_OnLoad (JavaVM * vm, void * reserved)
{
  KestrelAgentBridgeState * state = reserved;

  kestrel_agent_main (state->agent_parameters, &state->unload_policy, state->injector_state);

  return JNI_VERSION_1_6;
}

#endif
