#ifndef __RESIN_MEMORY_H__
#define __RESIN_MEMORY_H__

#include "resindefs.h"

typedef guint ResinPtrauthSupport;
typedef guint ResinPageProtection;
typedef struct _ResinMatchPattern ResinMatchPattern;

enum _ResinPtrauthSupport
{
  RESIN_PTRAUTH_INVALID,
  RESIN_PTRAUTH_UNSUPPORTED,
  RESIN_PTRAUTH_SUPPORTED
};

enum _ResinPageProtection
{
  RESIN_PAGE_NO_ACCESS = 0,
  RESIN_PAGE_READ      = (1 << 0),
  RESIN_PAGE_WRITE     = (1 << 1),
  RESIN_PAGE_EXECUTE   = (1 << 2),
};

typedef void (* ResinMemoryPatchApplyFunc) (gpointer mem, gpointer user_data);
typedef gboolean (* ResinMemoryScanMatchFunc) (ResinAddress address, gsize size,
    gpointer user_data);

gpointer resin_sign_code_pointer (gpointer value);
gpointer resin_strip_code_pointer (gpointer value);
ResinAddress resin_sign_code_address (ResinAddress value);
ResinAddress resin_strip_code_address (ResinAddress value);
ResinPtrauthSupport resin_query_ptrauth_support (void);
gboolean resin_memory_query_protection (gconstpointer address,
    ResinPageProtection * prot);
gboolean resin_memory_query_region (gconstpointer address, ResinMemoryRange * range,
    ResinPageProtection * prot);
guint8 * resin_memory_read (gconstpointer address, gsize len,
    gsize * n_bytes_read);
gsize resin_memory_read_into (gconstpointer address, gsize len, guint8 * buffer);
gboolean resin_memory_write (gpointer address, const guint8 * bytes, gsize len);
gboolean resin_memory_patch_code (gpointer address, gsize size,
    ResinMemoryPatchApplyFunc apply, gpointer apply_data);
gboolean resin_memory_mark_code (gpointer address, gsize size);

void resin_memory_scan (const ResinMemoryRange * range,
    const ResinMatchPattern * pattern, ResinMemoryScanMatchFunc func,
    gpointer user_data);

ResinMatchPattern * resin_match_pattern_new_from_string (
    const gchar * pattern_str);
ResinMatchPattern * resin_match_pattern_ref (ResinMatchPattern * pattern);
void resin_match_pattern_unref (ResinMatchPattern * pattern);
guint resin_match_pattern_get_size (const ResinMatchPattern * pattern);

void resin_ensure_code_readable (gconstpointer address, gsize size);

void resin_mprotect (gpointer address, gsize size, ResinPageProtection prot);
gboolean resin_try_mprotect (gpointer address, gsize size,
    ResinPageProtection prot);

void resin_clear_cache (gpointer address, gsize size);

#endif
