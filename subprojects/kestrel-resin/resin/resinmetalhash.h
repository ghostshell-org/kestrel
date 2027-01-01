/* GLIB - Library of useful routines for C programming
 * Copyright (C) 1995-1997  Peter Mattis, Spencer Kimball and Josh MacDonald
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

/*
 * Modified by the GLib Team and others 1997-2000.  See the AUTHORS
 * file for a list of people on the GLib Team.  See the ChangeLog
 * files for a list of changes.  These files are distributed with
 * GLib at ftp://ftp.gtk.org/pub/gtk/.
 */

#ifndef __RESIN_METAL_HASH_H__
#define __RESIN_METAL_HASH_H__

#include <resin/resindefs.h>

G_BEGIN_DECLS

typedef struct _ResinMetalHashTable ResinMetalHashTable;
typedef struct _ResinMetalHashTableIter ResinMetalHashTableIter;

struct _ResinMetalHashTableIter
{
  gpointer dummy1;
  gpointer dummy2;
  gpointer dummy3;
  int dummy4;
  gboolean dummy5;
  gpointer dummy6;
};

RESIN_API ResinMetalHashTable * resin_metal_hash_table_new (GHashFunc hash_func,
    GEqualFunc key_equal_func);
RESIN_API ResinMetalHashTable * resin_metal_hash_table_new_full (GHashFunc hash_func,
    GEqualFunc key_equal_func, GDestroyNotify key_destroy_func,
    GDestroyNotify value_destroy_func);
RESIN_API void resin_metal_hash_table_destroy (ResinMetalHashTable * hash_table);
RESIN_API gboolean resin_metal_hash_table_insert (ResinMetalHashTable * hash_table,
    gpointer key, gpointer value);
RESIN_API gboolean resin_metal_hash_table_replace (ResinMetalHashTable * hash_table,
    gpointer key, gpointer value);
RESIN_API gboolean resin_metal_hash_table_add (ResinMetalHashTable * hash_table,
    gpointer key);
RESIN_API gboolean resin_metal_hash_table_remove (ResinMetalHashTable * hash_table,
    gconstpointer key);
RESIN_API void resin_metal_hash_table_remove_all (ResinMetalHashTable * hash_table);
RESIN_API gboolean resin_metal_hash_table_steal (ResinMetalHashTable * hash_table,
    gconstpointer key);
RESIN_API void resin_metal_hash_table_steal_all (ResinMetalHashTable * hash_table);
RESIN_API gpointer resin_metal_hash_table_lookup (ResinMetalHashTable * hash_table,
    gconstpointer key);
RESIN_API gboolean resin_metal_hash_table_contains (ResinMetalHashTable * hash_table,
    gconstpointer key);
RESIN_API gboolean resin_metal_hash_table_lookup_extended (
    ResinMetalHashTable * hash_table, gconstpointer lookup_key,
    gpointer * orig_key, gpointer * value);
RESIN_API void resin_metal_hash_table_foreach (ResinMetalHashTable * hash_table,
    GHFunc func, gpointer user_data);
RESIN_API gpointer resin_metal_hash_table_find (ResinMetalHashTable * hash_table,
    GHRFunc predicate, gpointer user_data);
RESIN_API guint resin_metal_hash_table_foreach_remove (
    ResinMetalHashTable * hash_table, GHRFunc func, gpointer user_data);
RESIN_API guint resin_metal_hash_table_foreach_steal (ResinMetalHashTable * hash_table,
    GHRFunc func, gpointer user_data);
RESIN_API guint resin_metal_hash_table_size (ResinMetalHashTable * hash_table);

RESIN_API void resin_metal_hash_table_iter_init (ResinMetalHashTableIter * iter,
    ResinMetalHashTable * hash_table);
RESIN_API gboolean resin_metal_hash_table_iter_next (ResinMetalHashTableIter * iter,
    gpointer * key, gpointer * value);
RESIN_API ResinMetalHashTable* resin_metal_hash_table_iter_get_hash_table (
    ResinMetalHashTableIter * iter);
RESIN_API void resin_metal_hash_table_iter_remove (ResinMetalHashTableIter * iter);
RESIN_API void resin_metal_hash_table_iter_replace (ResinMetalHashTableIter * iter,
    gpointer value);
RESIN_API void resin_metal_hash_table_iter_steal (ResinMetalHashTableIter * iter);

RESIN_API ResinMetalHashTable * resin_metal_hash_table_ref (
    ResinMetalHashTable * hash_table);
RESIN_API void resin_metal_hash_table_unref (ResinMetalHashTable * hash_table);

G_END_DECLS

#endif
