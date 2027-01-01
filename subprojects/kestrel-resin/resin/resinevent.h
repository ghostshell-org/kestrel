/*
 * Copyright (C) 2009-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_EVENT_H__
#define __RESIN_EVENT_H__

#include <resin/resindefs.h>

G_BEGIN_DECLS

typedef guint ResinEventType;

typedef union _ResinEvent ResinEvent;

typedef struct _ResinAnyEvent     ResinAnyEvent;
typedef struct _ResinCallEvent    ResinCallEvent;
typedef struct _ResinRetEvent     ResinRetEvent;
typedef struct _ResinExecEvent    ResinExecEvent;
typedef struct _ResinBlockEvent   ResinBlockEvent;
typedef struct _ResinCompileEvent ResinCompileEvent;

enum _ResinEventType
{
  RESIN_NOTHING     = 0,
  RESIN_CALL        = 1 << 0,
  RESIN_RET         = 1 << 1,
  RESIN_EXEC        = 1 << 2,
  RESIN_BLOCK       = 1 << 3,
  RESIN_COMPILE     = 1 << 4,
};

struct _ResinAnyEvent
{
  ResinEventType type;
};

struct _ResinCallEvent
{
  ResinEventType type;

  gpointer location;
  gpointer target;
  gint depth;
};

struct _ResinRetEvent
{
  ResinEventType type;

  gpointer location;
  gpointer target;
  gint depth;
};

struct _ResinExecEvent
{
  ResinEventType type;

  gpointer location;
};

struct _ResinBlockEvent
{
  ResinEventType type;

  gpointer start;
  gpointer end;
};

struct _ResinCompileEvent
{
  ResinEventType type;

  gpointer start;
  gpointer end;
};

union _ResinEvent
{
  ResinEventType type;

  ResinAnyEvent any;
  ResinCallEvent call;
  ResinRetEvent ret;
  ResinExecEvent exec;
  ResinBlockEvent block;
  ResinCompileEvent compile;
};

G_END_DECLS

#endif
