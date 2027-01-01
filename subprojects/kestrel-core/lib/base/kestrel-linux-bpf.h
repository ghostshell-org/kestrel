#ifndef __KESTREL_LINUX_BPF_H__
#define __KESTREL_LINUX_BPF_H__

#include <glib.h>

G_BEGIN_DECLS

#define KESTREL_BPF_RINGBUF_HEADER_SIZE 8

typedef guint32 KestrelBpfRingbufFlags;

enum _KestrelBpfRingbufFlags
{
  KESTREL_BPF_RINGBUF_BUSY    = (1U << 31),
  KESTREL_BPF_RINGBUF_DISCARD = (1U << 30),
};

G_END_DECLS

#endif
