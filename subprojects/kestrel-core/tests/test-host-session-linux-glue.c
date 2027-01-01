#include <glib.h>

#ifdef HAVE_LINUX

#include <signal.h>

static void kestrel_host_session_test_linux_on_sigchld (int sig);

static struct sigaction kestrel_host_session_test_linux_saved_sigchld_action;

void
kestrel_host_session_test_linux_install_sigchld_handler (void)
{
  struct sigaction action = { 0, };

  action.sa_handler = kestrel_host_session_test_linux_on_sigchld;
  sigemptyset (&action.sa_mask);
  action.sa_flags = SA_RESTART;
  sigaction (SIGCHLD, &action, &kestrel_host_session_test_linux_saved_sigchld_action);
}

gboolean
kestrel_host_session_test_linux_sigchld_handler_is_installed (void)
{
  struct sigaction action;

  sigaction (SIGCHLD, NULL, &action);

  return action.sa_handler == kestrel_host_session_test_linux_on_sigchld;
}

void
kestrel_host_session_test_linux_reset_sigchld_handler (void)
{
  struct sigaction action = { 0, };

  action.sa_handler = SIG_DFL;
  sigemptyset (&action.sa_mask);
  sigaction (SIGCHLD, &action, &kestrel_host_session_test_linux_saved_sigchld_action);
}

void
kestrel_host_session_test_linux_restore_sigchld_handler (void)
{
  sigaction (SIGCHLD, &kestrel_host_session_test_linux_saved_sigchld_action, NULL);
}

static void
kestrel_host_session_test_linux_on_sigchld (int sig)
{
}

#endif
