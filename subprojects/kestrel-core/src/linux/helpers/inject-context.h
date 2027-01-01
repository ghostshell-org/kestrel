#ifndef __KESTREL_INJECT_CONTEXT_H__
#define __KESTREL_INJECT_CONTEXT_H__

#ifdef NOLIBC
# ifdef __ANDROID__
typedef long pthread_t;
# else
typedef void * pthread_t;
typedef struct _pthread_attr_t pthread_attr_t;
typedef unsigned int socklen_t;
# endif
struct msghdr;
struct sockaddr;
#else
# include <dlfcn.h>
# include <pthread.h>
# include <stdint.h>
# include <sys/mman.h>
# include <sys/socket.h>
#endif

typedef size_t KestrelBootstrapStatus;
typedef struct _KestrelBootstrapContext KestrelBootstrapContext;
typedef struct _KestrelLoaderContext KestrelLoaderContext;
typedef struct _KestrelLibcApi KestrelLibcApi;
typedef struct _KestrelMappedAgentRequest KestrelMappedAgentRequest;
typedef struct _KestrelMappedAgent KestrelMappedAgent;
typedef struct _KestrelMappedAgentOp KestrelMappedAgentOp;
typedef uint32_t KestrelMappedAgentOpType;
typedef uint8_t KestrelMessageType;
typedef struct _KestrelHelloMessage KestrelHelloMessage;
typedef struct _KestrelReservedMessage KestrelReservedMessage;
typedef struct _KestrelByeMessage KestrelByeMessage;
typedef int KestrelRtldFlavor;

enum _KestrelBootstrapStatus
{
  KESTREL_BOOTSTRAP_ALLOCATION_SUCCESS,
  KESTREL_BOOTSTRAP_ALLOCATION_ERROR,

  KESTREL_BOOTSTRAP_SUCCESS,
  KESTREL_BOOTSTRAP_AUXV_NOT_FOUND,
  KESTREL_BOOTSTRAP_TOO_EARLY,
  KESTREL_BOOTSTRAP_LIBC_LOAD_ERROR,
  KESTREL_BOOTSTRAP_LIBC_UNSUPPORTED,
};

struct _KestrelBootstrapContext
{
  void * allocation_base;
  size_t allocation_size;

  size_t page_size;
  const char * fallback_ld;
  const char * fallback_libc;
  KestrelRtldFlavor rtld_flavor;
  void * rtld_base;
  void * r_brk;
  int enable_ctrlfds;
  int ctrlfds[2];
  KestrelLibcApi * libc;
};

struct _KestrelLoaderContext
{
  int ctrlfds[2];
  const char * agent_entrypoint;
  const char * agent_data;
  const char * fallback_address;
  KestrelLibcApi * libc;

  pthread_t worker;
  void * agent_handle;
  void (* agent_entrypoint_impl) (const char * data, int * unload_policy, void * injector_state);

  int agent_mapped;
  void (* agent_destructor) (void);
  void * agent_base;
  size_t agent_size;
};

struct _KestrelLibcApi
{
  int (* printf) (const char * format, ...);
  int (* sprintf) (char * str, const char * format, ...);

  void * (* mmap) (void * addr, size_t length, int prot, int flags, int fd, long offset);
  int (* munmap) (void * addr, size_t length);
  int (* socket) (int domain, int type, int protocol);
  int (* socketpair) (int domain, int type, int protocol, int sv[2]);
  int (* connect) (int sockfd, const struct sockaddr * addr, socklen_t addrlen);
  ssize_t (* recvmsg) (int sockfd, struct msghdr * msg, int flags);
  ssize_t (* send) (int sockfd, const void * buf, size_t len, int flags);
  int (* fcntl) (int fd, int cmd, ...);
  int (* close) (int fd);

  int (* pthread_create) (pthread_t * thread, const pthread_attr_t * attr, void * (* start_routine) (void *), void * arg);
  int (* pthread_detach) (pthread_t thread);

  void * (* dlopen) (const char * filename, int flags, const void * caller_addr);
  int dlopen_flags;
  int (* dlclose) (void * handle);
  void * (* dlsym) (void * handle, const char * symbol, const void * caller_addr);
  char * (* dlerror) (void);
};

struct _KestrelMappedAgentRequest
{
  uint64_t size;
  uint32_t dependency_count;
  uint32_t padding;
};

struct _KestrelMappedAgent
{
  uint64_t constructor;
  uint64_t destructor;
  uint64_t entrypoint;
  uint32_t op_count;
  uint32_t padding;
};

struct _KestrelMappedAgentOp
{
  KestrelMappedAgentOpType type;
  int32_t prot;
  uint64_t address;
  uint64_t size;
  uint64_t offset;
};

enum _KestrelMappedAgentOpType
{
  KESTREL_MAPPED_AGENT_OP_WRITE,
  KESTREL_MAPPED_AGENT_OP_MAP,
  KESTREL_MAPPED_AGENT_OP_PROTECT,
  KESTREL_MAPPED_AGENT_OP_MARK_CODE,
};

enum _KestrelMessageType
{
  KESTREL_MESSAGE_HELLO,
  KESTREL_MESSAGE_RESERVED,
  KESTREL_MESSAGE_READY,
  KESTREL_MESSAGE_ACK,
  KESTREL_MESSAGE_BYE,
  KESTREL_MESSAGE_ERROR_DLOPEN,
  KESTREL_MESSAGE_ERROR_DLSYM,
  KESTREL_MESSAGE_ERROR_MAP,
};

struct _KestrelHelloMessage
{
  pid_t thread_id;
};

struct _KestrelReservedMessage
{
  uint64_t base;
};

struct _KestrelByeMessage
{
  int unload_policy;
};

enum _KestrelRtldFlavor
{
  KESTREL_RTLD_UNKNOWN,
  KESTREL_RTLD_NONE,
  KESTREL_RTLD_GLIBC,
  KESTREL_RTLD_UCLIBC,
  KESTREL_RTLD_MUSL,
  KESTREL_RTLD_ANDROID,
};

#endif
