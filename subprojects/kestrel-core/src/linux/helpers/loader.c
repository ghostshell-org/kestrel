#include "inject-context.h"
#include "syscall.h"

#include <alloca.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <stdbool.h>
#include <stddef.h>
#include <unistd.h>
#include <sys/un.h>

#ifndef SOCK_CLOEXEC
# define SOCK_CLOEXEC 0x80000
#endif

typedef int KestrelUnloadPolicy;
typedef struct _KestrelLinuxInjectorState KestrelLinuxInjectorState;
typedef union _KestrelControlMessage KestrelControlMessage;

enum _KestrelUnloadPolicy
{
  KESTREL_UNLOAD_POLICY_IMMEDIATE,
  KESTREL_UNLOAD_POLICY_RESIDENT,
  KESTREL_UNLOAD_POLICY_DEFERRED,
};

struct _KestrelLinuxInjectorState
{
  int kestrel_ctrlfd;
  int agent_ctrlfd;
  uint64_t mapped_base;
  size_t mapped_size;
};

union _KestrelControlMessage
{
  struct cmsghdr header;
  uint8_t storage[CMSG_SPACE (sizeof (int))];
};

static void * kestrel_main (void * user_data);

static bool kestrel_map_agent (KestrelLoaderContext * ctx, int sockfd, const KestrelLibcApi * libc);
static bool kestrel_load_dependency (int sockfd, const KestrelLibcApi * libc);
static bool kestrel_apply_mapped_agent_op (const KestrelMappedAgentOp * op, int codefd, int sockfd,
    const KestrelLibcApi * libc);
static void kestrel_clear_cache (void * address, size_t size);

static int kestrel_connect (const char * address, const KestrelLibcApi * libc);
static bool kestrel_send_hello (int sockfd, pid_t thread_id, const KestrelLibcApi * libc);
static bool kestrel_send_reserved (int sockfd, void * base, const KestrelLibcApi * libc);
static bool kestrel_send_ready (int sockfd, const KestrelLibcApi * libc);
static bool kestrel_receive_ack (int sockfd, const KestrelLibcApi * libc);
static bool kestrel_send_bye (int sockfd, KestrelUnloadPolicy unload_policy, const KestrelLibcApi * libc);
static bool kestrel_send_error (int sockfd, KestrelMessageType type, const char * message, const KestrelLibcApi * libc);

static bool kestrel_receive_chunk (int sockfd, void * buffer, size_t length, const KestrelLibcApi * api);
static int kestrel_receive_fd (int sockfd, const KestrelLibcApi * libc);
static bool kestrel_send_chunk (int sockfd, const void * buffer, size_t length, const KestrelLibcApi * libc);
static void kestrel_enable_close_on_exec (int fd, const KestrelLibcApi * libc);

static size_t kestrel_strlen (const char * str);

static pid_t kestrel_getpid (void);
static pid_t kestrel_gettid (void);

__attribute__ ((section (".text.entrypoint")))
__attribute__ ((visibility ("default")))
void
kestrel_load (KestrelLoaderContext * ctx)
{
  ctx->libc->pthread_create (&ctx->worker, NULL, kestrel_main, ctx);
}

static void *
kestrel_main (void * user_data)
{
  KestrelLoaderContext * ctx = user_data;
  const KestrelLibcApi * libc = ctx->libc;
  pid_t thread_id;
  KestrelUnloadPolicy unload_policy;
  int ctrlfd_for_peer, ctrlfd, agent_codefd, agent_ctrlfd;
  KestrelLinuxInjectorState injector_state;

  thread_id = kestrel_gettid ();
  unload_policy = KESTREL_UNLOAD_POLICY_IMMEDIATE;
  ctrlfd = -1;
  agent_codefd = -1;
  agent_ctrlfd = -1;

  ctrlfd_for_peer = ctx->ctrlfds[0];
  if (ctrlfd_for_peer != -1)
    libc->close (ctrlfd_for_peer);

  ctrlfd = ctx->ctrlfds[1];
  if (ctrlfd != -1)
  {
    if (!kestrel_send_hello (ctrlfd, thread_id, libc))
    {
      libc->close (ctrlfd);
      ctrlfd = -1;
    }
  }
  if (ctrlfd == -1)
  {
    ctrlfd = kestrel_connect (ctx->fallback_address, libc);
    if (ctrlfd == -1)
      goto beach;

    if (!kestrel_send_hello (ctrlfd, thread_id, libc))
      goto beach;
  }

  if (ctx->agent_handle == NULL && ctx->agent_mapped)
  {
    if (!kestrel_map_agent (ctx, ctrlfd, libc))
      goto beach;
  }
  else if (ctx->agent_handle == NULL)
  {
    char agent_path[32];
    const void * pretend_caller_addr = libc->close;

    agent_codefd = kestrel_receive_fd (ctrlfd, libc);
    if (agent_codefd == -1)
      goto beach;

    /*
     * Spell out our PID instead of using /proc/self so the path resolves the same
     * from outside the process. An attached debugger handles the dynamic linker's
     * library-load event by reading the new object from this path; with /proc/self
     * that read hits the debugger's own fd table and fails, wedging the thread mid
     * dlopen (), so the agent never finishes loading.
     */
    libc->sprintf (agent_path, "/proc/%d/fd/%d", kestrel_getpid (), agent_codefd);

    ctx->agent_handle = libc->dlopen (agent_path, libc->dlopen_flags, pretend_caller_addr);
    if (ctx->agent_handle == NULL)
      goto dlopen_failed;

    if (agent_codefd != -1)
    {
      libc->close (agent_codefd);
      agent_codefd = -1;
    }

    ctx->agent_entrypoint_impl = libc->dlsym (ctx->agent_handle, ctx->agent_entrypoint, pretend_caller_addr);
    if (ctx->agent_entrypoint_impl == NULL)
      goto dlsym_failed;
  }

  agent_ctrlfd = kestrel_receive_fd (ctrlfd, libc);
  if (agent_ctrlfd != -1)
    kestrel_enable_close_on_exec (agent_ctrlfd, libc);

  if (!kestrel_send_ready (ctrlfd, libc))
    goto beach;
  if (!kestrel_receive_ack (ctrlfd, libc))
    goto beach;

  injector_state.kestrel_ctrlfd = ctrlfd;
  injector_state.agent_ctrlfd = agent_ctrlfd;
  injector_state.mapped_base = (size_t) ctx->agent_base;
  injector_state.mapped_size = ctx->agent_mapped ? ctx->agent_size : 0;

  ctx->agent_entrypoint_impl (ctx->agent_data, &unload_policy, &injector_state);

  ctrlfd = injector_state.kestrel_ctrlfd;
  agent_ctrlfd = injector_state.agent_ctrlfd;

  goto beach;

dlopen_failed:
  {
    kestrel_send_error (ctrlfd,
        KESTREL_MESSAGE_ERROR_DLOPEN,
        (libc->dlerror != NULL) ? libc->dlerror () : "Unable to load library",
        libc);
    goto beach;
  }
dlsym_failed:
  {
    kestrel_send_error (ctrlfd,
        KESTREL_MESSAGE_ERROR_DLSYM,
        (libc->dlerror != NULL) ? libc->dlerror () : "Unable to find entrypoint",
        libc);
    goto beach;
  }
beach:
  {
    if (unload_policy == KESTREL_UNLOAD_POLICY_IMMEDIATE && ctx->agent_handle != NULL)
    {
      if (ctx->agent_mapped)
      {
        ctx->agent_destructor ();
        libc->munmap (ctx->agent_base, ctx->agent_size);
      }
      else
      {
        libc->dlclose (ctx->agent_handle);
      }
    }

    if (unload_policy != KESTREL_UNLOAD_POLICY_DEFERRED)
      libc->pthread_detach (ctx->worker);

    if (agent_ctrlfd != -1)
      libc->close (agent_ctrlfd);

    if (agent_codefd != -1)
      libc->close (agent_codefd);

    if (ctrlfd != -1)
    {
      kestrel_send_bye (ctrlfd, unload_policy, libc);
      libc->close (ctrlfd);
    }

    return NULL;
  }
}

static bool
kestrel_map_agent (KestrelLoaderContext * ctx, int sockfd, const KestrelLibcApi * libc)
{
  bool success = false;
  int codefd;
  KestrelMappedAgentRequest request;
  void * base = MAP_FAILED;
  KestrelMappedAgent agent;
  uint32_t i;

  codefd = kestrel_receive_fd (sockfd, libc);
  if (codefd == -1)
    goto beach;

  if (!kestrel_receive_chunk (sockfd, &request, sizeof (request), libc))
    goto beach;

  for (i = 0; i != request.dependency_count; i++)
  {
    if (!kestrel_load_dependency (sockfd, libc))
      goto beach;
  }

  base = libc->mmap (NULL, request.size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (base == MAP_FAILED)
  {
    kestrel_send_error (sockfd, KESTREL_MESSAGE_ERROR_MAP, "Unable to reserve memory for agent", libc);
    goto beach;
  }

  if (!kestrel_send_reserved (sockfd, base, libc))
    goto beach;

  if (!kestrel_receive_chunk (sockfd, &agent, sizeof (agent), libc))
    goto beach;

  for (i = 0; i != agent.op_count; i++)
  {
    KestrelMappedAgentOp op;

    if (!kestrel_receive_chunk (sockfd, &op, sizeof (op), libc))
      goto beach;

    if (!kestrel_apply_mapped_agent_op (&op, codefd, sockfd, libc))
    {
      kestrel_send_error (sockfd, KESTREL_MESSAGE_ERROR_MAP, "Unable to map agent", libc);
      goto beach;
    }
  }

  ctx->agent_handle = base;
  ctx->agent_entrypoint_impl = (void *) (size_t) agent.entrypoint;
  ctx->agent_destructor = (void *) (size_t) agent.destructor;
  ctx->agent_base = base;
  ctx->agent_size = request.size;

  ((void (*) (void)) (size_t) agent.constructor) ();

  success = true;

beach:
  if (!success && base != MAP_FAILED)
    libc->munmap (base, request.size);
  if (codefd != -1)
    libc->close (codefd);

  return success;
}

static bool
kestrel_load_dependency (int sockfd, const KestrelLibcApi * libc)
{
  uint16_t length;
  char * name;

  if (!kestrel_receive_chunk (sockfd, &length, sizeof (length), libc))
    return false;

  name = alloca (length + 1);
  if (!kestrel_receive_chunk (sockfd, name, length, libc))
    return false;
  name[length] = '\0';

  if (libc->dlopen (name, libc->dlopen_flags, libc->close) == NULL)
  {
    kestrel_send_error (sockfd,
        KESTREL_MESSAGE_ERROR_DLOPEN,
        (libc->dlerror != NULL) ? libc->dlerror () : "Unable to load dependency",
        libc);
    return false;
  }

  return true;
}

static bool
kestrel_apply_mapped_agent_op (const KestrelMappedAgentOp * op, int codefd, int sockfd, const KestrelLibcApi * libc)
{
  void * address = (void *) (size_t) op->address;

  switch (op->type)
  {
    case KESTREL_MAPPED_AGENT_OP_WRITE:
      return kestrel_receive_chunk (sockfd, address, op->size, libc);
    case KESTREL_MAPPED_AGENT_OP_MAP:
      return libc->mmap (address, op->size, op->prot, MAP_PRIVATE | MAP_FIXED, codefd, op->offset) == address;
    case KESTREL_MAPPED_AGENT_OP_PROTECT:
      return kestrel_syscall_3 (SYS_mprotect, (size_t) address, op->size, op->prot) == 0;
    case KESTREL_MAPPED_AGENT_OP_MARK_CODE:
      if (kestrel_syscall_3 (SYS_mprotect, (size_t) address, op->size, PROT_READ | PROT_EXEC) != 0)
        return false;
      kestrel_clear_cache (address, op->size);
      return true;
    default:
      return false;
  }
}

static void
kestrel_clear_cache (void * address, size_t size)
{
#if defined (__aarch64__)
  uint64_t ctr, dline, iline;
  size_t start = (size_t) address;
  size_t end = start + size;
  size_t cursor;

  asm volatile ("mrs %0, ctr_el0" : "=r" (ctr));
  dline = 4 << ((ctr >> 16) & 0xf);
  iline = 4 << (ctr & 0xf);

  for (cursor = start & ~(dline - 1); cursor < end; cursor += dline)
    asm volatile ("dc cvau, %0" : : "r" (cursor) : "memory");
  asm volatile ("dsb ish" : : : "memory");

  for (cursor = start & ~(iline - 1); cursor < end; cursor += iline)
    asm volatile ("ic ivau, %0" : : "r" (cursor) : "memory");
  asm volatile ("dsb ish\n\tisb" : : : "memory");
#elif defined (__arm__)
  __builtin___clear_cache (address, (char *) address + size);
#elif defined (__mips__)
  kestrel_syscall_3 (SYS_cacheflush, (size_t) address, size, 3);
#endif
}

/* TODO: Handle EINTR. */

static int
kestrel_connect (const char * address, const KestrelLibcApi * libc)
{
  bool success = false;
  int sockfd;
  struct sockaddr_un addr;
  size_t len;
  const char * c;
  char ch;

  sockfd = libc->socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (sockfd == -1)
    goto beach;

  addr.sun_family = AF_UNIX;
  addr.sun_path[0] = '\0';
  for (c = address, len = 0; (ch = *c) != '\0'; c++, len++)
    addr.sun_path[1 + len] = ch;

  if (libc->connect (sockfd, (struct sockaddr *) &addr, offsetof (struct sockaddr_un, sun_path) + 1 + len) == -1)
    goto beach;

  success = true;

beach:
  if (!success && sockfd != -1)
  {
    libc->close (sockfd);
    sockfd = -1;
  }

  return sockfd;
}

static bool
kestrel_send_hello (int sockfd, pid_t thread_id, const KestrelLibcApi * libc)
{
  KestrelMessageType type = KESTREL_MESSAGE_HELLO;
  KestrelHelloMessage hello = {
    .thread_id = thread_id,
  };

  if (!kestrel_send_chunk (sockfd, &type, sizeof (type), libc))
    return false;

  return kestrel_send_chunk (sockfd, &hello, sizeof (hello), libc);
}

static bool
kestrel_send_reserved (int sockfd, void * base, const KestrelLibcApi * libc)
{
  KestrelMessageType type = KESTREL_MESSAGE_RESERVED;
  KestrelReservedMessage reserved = {
    .base = (size_t) base,
  };

  if (!kestrel_send_chunk (sockfd, &type, sizeof (type), libc))
    return false;

  return kestrel_send_chunk (sockfd, &reserved, sizeof (reserved), libc);
}

static bool
kestrel_send_ready (int sockfd, const KestrelLibcApi * libc)
{
  KestrelMessageType type = KESTREL_MESSAGE_READY;

  return kestrel_send_chunk (sockfd, &type, sizeof (type), libc);
}

static bool
kestrel_receive_ack (int sockfd, const KestrelLibcApi * libc)
{
  KestrelMessageType type;

  if (!kestrel_receive_chunk (sockfd, &type, sizeof (type), libc))
    return false;

  return type == KESTREL_MESSAGE_ACK;
}

static bool
kestrel_send_bye (int sockfd, KestrelUnloadPolicy unload_policy, const KestrelLibcApi * libc)
{
  KestrelMessageType type = KESTREL_MESSAGE_BYE;
  KestrelByeMessage bye = {
    .unload_policy = unload_policy,
  };

  if (!kestrel_send_chunk (sockfd, &type, sizeof (type), libc))
    return false;

  return kestrel_send_chunk (sockfd, &bye, sizeof (bye), libc);
}

static bool
kestrel_send_error (int sockfd, KestrelMessageType type, const char * message, const KestrelLibcApi * libc)
{
  uint16_t length;

  length = kestrel_strlen (message);

  #define KESTREL_SEND_VALUE(v) \
      if (!kestrel_send_chunk (sockfd, &(v), sizeof (v), libc)) \
        return false
  #define KESTREL_SEND_BYTES(data, size) \
      if (!kestrel_send_chunk (sockfd, data, size, libc)) \
        return false

  KESTREL_SEND_VALUE (type);
  KESTREL_SEND_VALUE (length);
  KESTREL_SEND_BYTES (message, length);

  return true;
}

static bool
kestrel_receive_chunk (int sockfd, void * buffer, size_t length, const KestrelLibcApi * libc)
{
  void * cursor = buffer;
  size_t remaining = length;

  while (remaining != 0)
  {
    struct iovec io = {
      .iov_base = cursor,
      .iov_len = remaining
    };
    struct msghdr msg;
    ssize_t n;

    /*
     * Avoid inline initialization to prevent the compiler attempting to insert
     * a call to memset.
     */
    msg.msg_name = NULL,
    msg.msg_namelen = 0,
    msg.msg_iov = &io,
    msg.msg_iovlen = 1,
    msg.msg_control = NULL,
    msg.msg_controllen = 0,

    n = libc->recvmsg (sockfd, &msg, 0);
    if (n <= 0)
      return false;

    cursor += n;
    remaining -= n;
  }

  return true;
}

static int
kestrel_receive_fd (int sockfd, const KestrelLibcApi * libc)
{
  int res;
  uint8_t dummy;
  struct iovec io = {
    .iov_base = &dummy,
    .iov_len = sizeof (dummy)
  };
  KestrelControlMessage control;
  struct msghdr msg;

  /*
   * Avoid inline initialization to prevent the compiler attempting to insert
   * a call to memset.
   */
  msg.msg_name = NULL,
  msg.msg_namelen = 0,
  msg.msg_iov = &io,
  msg.msg_iovlen = 1,
  msg.msg_control = &control,
  msg.msg_controllen = sizeof (control),

  res = libc->recvmsg (sockfd, &msg, 0);
  if (res == -1 || res == 0 || msg.msg_controllen == 0)
    return -1;

  return *((int *) CMSG_DATA (CMSG_FIRSTHDR (&msg)));
}

static bool
kestrel_send_chunk (int sockfd, const void * buffer, size_t length, const KestrelLibcApi * libc)
{
  const void * cursor = buffer;
  size_t remaining = length;

  while (remaining != 0)
  {
    ssize_t n;

    n = libc->send (sockfd, cursor, remaining, MSG_NOSIGNAL);
    if (n == -1)
      return false;

    cursor += n;
    remaining -= n;
  }

  return true;
}

static void
kestrel_enable_close_on_exec (int fd, const KestrelLibcApi * libc)
{
  libc->fcntl (fd, F_SETFD, libc->fcntl (fd, F_GETFD) | FD_CLOEXEC);
}

static size_t
kestrel_strlen (const char * str)
{
  size_t n = 0;
  const char * cursor;

  for (cursor = str; *cursor != '\0'; cursor++)
  {
    asm ("");
    n++;
  }

  return n;
}

static pid_t
kestrel_getpid (void)
{
  return kestrel_syscall_0 (SYS_getpid);
}

static pid_t
kestrel_gettid (void)
{
  return kestrel_syscall_0 (SYS_gettid);
}
