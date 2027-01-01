/*
 * Copyright (C) 2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_V8_CHECKSUM_H__
#define __RESIN_V8_CHECKSUM_H__

#include "resinv8core.h"

struct ResinV8Checksum
{
  ResinV8Core * core;

  GHashTable * checksums;
};

G_GNUC_INTERNAL void _resin_v8_checksum_init (ResinV8Checksum * self,
    ResinV8Core * core, v8::Local<v8::ObjectTemplate> scope);
G_GNUC_INTERNAL void _resin_v8_checksum_realize (ResinV8Checksum * self);
G_GNUC_INTERNAL void _resin_v8_checksum_dispose (ResinV8Checksum * self);
G_GNUC_INTERNAL void _resin_v8_checksum_finalize (ResinV8Checksum * self);

#endif
