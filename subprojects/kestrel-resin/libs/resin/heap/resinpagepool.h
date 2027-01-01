/*
 * Copyright (C) 2008-2018 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#ifndef __RESIN_PAGE_POOL_H__
#define __RESIN_PAGE_POOL_H__

#include <glib-object.h>
#include <resin/resindefs.h>

G_BEGIN_DECLS

#define RESIN_TYPE_PAGE_POOL (resin_page_pool_get_type ())
G_DECLARE_FINAL_TYPE (ResinPagePool, resin_page_pool, RESIN, PAGE_POOL, GObject)

typedef enum _ResinProtectMode ResinProtectMode;
typedef struct _ResinBlockDetails ResinBlockDetails;

enum _ResinProtectMode
{
  RESIN_PROTECT_MODE_ABOVE = 1
};

struct _ResinBlockDetails
{
  gpointer address;
  gsize size;
  gpointer guard;
  gsize guard_size;
  gboolean allocated;
};

RESIN_API ResinPagePool * resin_page_pool_new (ResinProtectMode protect_mode,
    guint n_pages);

RESIN_API gpointer resin_page_pool_try_alloc (ResinPagePool * self, guint size);
RESIN_API gboolean resin_page_pool_try_free (ResinPagePool * self, gpointer mem);

RESIN_API guint resin_page_pool_peek_available (ResinPagePool * self);
RESIN_API guint resin_page_pool_peek_used (ResinPagePool * self);
RESIN_API void resin_page_pool_get_bounds (ResinPagePool * self, guint8 ** lower,
    guint8 ** upper);
RESIN_API gboolean resin_page_pool_query_block_details (ResinPagePool * self,
    gconstpointer mem, ResinBlockDetails * details);

G_END_DECLS

#endif
