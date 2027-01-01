#ifndef __KESTREL_SYSCALL_H__
#define __KESTREL_SYSCALL_H__

#ifndef NOLIBC
# include <unistd.h>
#endif
#include <sys/syscall.h>

#define kestrel_syscall_0(n)          kestrel_syscall_4 (n, 0, 0, 0, 0)
#define kestrel_syscall_1(n, a)       kestrel_syscall_4 (n, a, 0, 0, 0)
#define kestrel_syscall_2(n, a, b)    kestrel_syscall_4 (n, a, b, 0, 0)
#define kestrel_syscall_3(n, a, b, c) kestrel_syscall_4 (n, a, b, c, 0)

ssize_t kestrel_syscall_4 (size_t n, size_t a, size_t b, size_t c, size_t d);

#endif
