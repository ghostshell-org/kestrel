#ifndef __KESTREL_PROSPERO_H__
#define __KESTREL_PROSPERO_H__

#ifdef HAVE_PROSPERO

#include <resin/resin.h>

G_BEGIN_DECLS

#define KESTREL_PROSPERO_AGENT_ARGS_SYMBOL "kestrel_prospero_agent_args"
#define KESTREL_PROSPERO_HELLO_BYTE 0xff

typedef struct _KestrelProsperoAgentArgs KestrelProsperoAgentArgs;

struct _KestrelProsperoAgentArgs
{
  ResinAddress agent_parameters;
  gint fifo_fd;
  gint agent_ctrlfd;
  ResinMemoryRange mapped_range;
};

typedef struct _KestrelProsperoAppLaunchContext KestrelProsperoAppLaunchContext;

struct _KestrelProsperoAppLaunchContext
{
  guint32 size;
  guint32 user_id;
  guint32 app_opt;
  guint64 crash_report;
  guint32 check_flag;
};

extern int sceUserServiceInitialize (void * params);
extern int sceUserServiceGetForegroundUser (guint32 * user_id);
extern int sceSystemServiceLaunchApp (const gchar * title_id, gchar ** argv, KestrelProsperoAppLaunchContext * ctx);

G_END_DECLS

#endif

#endif
