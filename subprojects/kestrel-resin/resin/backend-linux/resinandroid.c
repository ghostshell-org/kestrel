/*
 * Copyright (C) 2010-2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resin/resinandroid.h"

#include "resin-init.h"
#include "resinlinux-priv.h"
#include "resinmodule-elf.h"
#include "resin/resinlinux.h"

#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <string.h>
#include <sys/system_properties.h>

#if (defined (HAVE_I386) && GLIB_SIZEOF_VOID_P == 4) || defined (HAVE_ARM)
# define RESIN_ANDROID_LEGACY_SOINFO 1
#endif

#define RESIN_ANDROID_VDSO_MODULE_NAME "linux-vdso.so.1"

#if GLIB_SIZEOF_VOID_P == 4
# define RESIN_LIBCXX_TINY_STRING_CAPACITY 11
#else
# define RESIN_LIBCXX_TINY_STRING_CAPACITY 23
#endif

typedef struct _ResinEnumerateModulesContext ResinEnumerateModulesContext;
typedef struct _ResinHandleContext ResinHandleContext;

typedef struct _ResinSoinfoDetails ResinSoinfoDetails;
typedef gboolean (* ResinFoundSoinfoFunc) (const ResinSoinfoDetails * details,
    gpointer user_data);

typedef struct _ResinLinkerApi ResinLinkerApi;

typedef struct _ResinSoinfo ResinSoinfo;
typedef struct _ResinSoinfoHead ResinSoinfoHead;
typedef struct _ResinSoinfoBody ResinSoinfoBody;
typedef struct _ResinSoinfoExtrasPre33 ResinSoinfoExtrasPre33;
typedef struct _ResinSoinfoExtrasPost33 ResinSoinfoExtrasPost33;
typedef struct _ResinSoinfoModern ResinSoinfoModern;
typedef struct _ResinSoinfoLegacy23 ResinSoinfoLegacy23;
typedef struct _ResinSoinfoLegacy ResinSoinfoLegacy;
typedef guint32 ResinSoinfoFlags;
typedef struct _ResinSoinfoListModern ResinSoinfoListModern;
typedef struct _ResinSoinfoListLegacy ResinSoinfoListLegacy;
typedef struct _ResinSoinfoListHeader ResinSoinfoListHeader;
typedef struct _ResinSoinfoListEntry ResinSoinfoListEntry;

typedef struct _ResinFindDlopenApiContext ResinFindDlopenApiContext;
typedef struct _ResinFindDlMutexContext ResinFindDlMutexContext;
typedef struct _ResinFindFunctionSignatureContext ResinFindFunctionSignatureContext;
typedef struct _ResinFunctionSignature ResinFunctionSignature;

typedef union _ResinLibcxxString ResinLibcxxString;
typedef struct _ResinLibcxxTinyString ResinLibcxxTinyString;
typedef struct _ResinLibcxxHugeString ResinLibcxxHugeString;

struct _ResinHandleContext
{
  int flags;
  gpointer caller_address;
};

struct _ResinEnumerateModulesContext
{
  ResinFoundModuleFunc func;
  gpointer user_data;
};

struct _ResinSoinfoDetails
{
  const gchar * path;
  ResinSoinfo * si;
  ResinSoinfoBody * body;
  ResinLinkerApi * api;
};

struct _ResinLinkerApi
{
  ResinAndroidDlopenImpl dlopen;
  ResinAndroidDlsymImpl dlsym;
  gpointer trusted_caller;

  void * (* do_dlopen) (const char * filename, int flags, const void * extinfo,
      void * caller_addr);
  guint8 (* do_dlsym) (void * handle, const char * sym_name,
      const char * sym_ver, void * caller_addr, void ** symbol);

  pthread_mutex_t * dl_mutex;

  ResinSoinfo * (* solist_get_head) (void);
  ResinSoinfo ** solist;
  ResinSoinfo * libdl_info;
  ResinSoinfo * (* solist_get_somain) (void);
  ResinSoinfo ** somain;
  ResinSoinfo * somain_node;

  const char * (* soinfo_get_path) (ResinSoinfo * si);
};

struct _ResinSoinfoListModern
{
  ResinSoinfoListHeader * header;
};

struct _ResinSoinfoListLegacy
{
  ResinSoinfoListEntry * head;
  ResinSoinfoListEntry * tail;
};

struct _ResinSoinfoListHeader
{
  ResinSoinfoListEntry * head;
  ResinSoinfoListEntry * tail;
};

struct _ResinSoinfoListEntry
{
  ResinSoinfoListEntry * next;
  ResinSoinfo * element;
};

struct _ResinLibcxxTinyString
{
  guint8 size;
  gchar data[RESIN_LIBCXX_TINY_STRING_CAPACITY];
};

struct _ResinLibcxxHugeString
{
  gsize capacity;
  gsize size;
  gchar * data;
};

union _ResinLibcxxString
{
  ResinLibcxxTinyString tiny;
  ResinLibcxxHugeString huge;
};

struct _ResinSoinfoHead
{
#ifdef RESIN_ANDROID_LEGACY_SOINFO
  gchar old_name[128];
#endif

  const ElfW(Phdr) * phdr;
  gsize phnum;
};

struct _ResinSoinfoExtrasPre33
{
  ResinSoinfoListLegacy children;
  ResinSoinfoListLegacy parents;

  /* version >= 1 */
  off64_t file_offset;
  guint32 rtld_flags;
  guint32 dt_flags_1;
  gsize strtab_size;

  /* version >= 2 */
  gsize gnu_nbucket;
  guint32 * gnu_bucket;
  guint32 * gnu_chain;
  guint32 gnu_maskwords;
  guint32 gnu_shift2;
  ElfW(Addr) * gnu_bloom_filter;

  ResinSoinfo * local_group_root;

  guint8 * android_relocs;
  gsize android_relocs_size;

  const gchar * soname;
  ResinLibcxxString realpath;

  const ElfW(Versym) * versym;

  ElfW(Addr) verdef_ptr;
  gsize verdef_cnt;

  ElfW(Addr) verneed_ptr;
  gsize verneed_cnt;

  gint target_sdk_version;

  /* For now we don't need anything from version >= 3. */
};

struct _ResinSoinfoExtrasPost33
{
  ResinSoinfoListModern children;
  ResinSoinfoListModern parents;

  off64_t file_offset;
  guint32 rtld_flags;
  guint32 dt_flags_1;
  gsize strtab_size;

  gsize gnu_nbucket;
  guint32 * gnu_bucket;
  guint32 * gnu_chain;
  guint32 gnu_maskwords;
  guint32 gnu_shift2;
  ElfW(Addr) * gnu_bloom_filter;

  ResinSoinfo * local_group_root;

  guint8 * android_relocs;
  gsize android_relocs_size;

  ResinLibcxxString soname;
  ResinLibcxxString realpath;

  const ElfW(Versym) * versym;

  ElfW(Addr) verdef_ptr;
  gsize verdef_cnt;

  ElfW(Addr) verneed_ptr;
  gsize verneed_cnt;

  gint target_sdk_version;
};

struct _ResinSoinfoBody
{
#ifdef RESIN_ANDROID_LEGACY_SOINFO
  ElfW(Addr) unused0;
#endif
  ElfW(Addr) base;
  gsize size;

#ifdef RESIN_ANDROID_LEGACY_SOINFO
  guint32 unused1;
#endif

  ElfW(Dyn) * dynamic;

#ifdef RESIN_ANDROID_LEGACY_SOINFO
  guint32 unused2;
  guint32 unused3;
#endif

  ResinSoinfo * next;

  ResinSoinfoFlags flags;

  const gchar * strtab;
  ElfW(Sym) * symtab;

  gsize nbucket;
  gsize nchain;
  guint32 * bucket;
  guint32 * chain;

#if GLIB_SIZEOF_VOID_P == 4
  ElfW(Addr) ** plt_got;
#endif

  gpointer plt_relx;
  gsize plt_relx_count;

  gpointer relx;
  gsize relx_count;

  gpointer * preinit_array;
  gsize preinit_array_count;

  gpointer * init_array;
  gsize init_array_count;
  gpointer * fini_array;
  gsize fini_array_count;

  gpointer init_func;
  gpointer fini_func;

#if defined (HAVE_ARM)
  guint32 * arm_exidx;
  gsize arm_exidx_count;
#elif defined (HAVE_MIPS)
  guint32 mips_symtabno;
  guint32 mips_local_gotno;
  guint32 mips_gotsym;
#endif

  gsize ref_count;

  struct link_map link_map_head;

  guint8 constructors_called;

  ElfW(Addr) load_bias;

#if GLIB_SIZEOF_VOID_P == 4
  guint8 has_text_relocations;
#endif
  guint8 has_dt_symbolic;

  /* Next part of structure only present when NEW_FORMAT is in flags. */
  guint32 version;

  /* version >= 0 */
  dev_t st_dev;
  ino_t st_ino;

  union
  {
    ResinSoinfoExtrasPre33 pre33;
    ResinSoinfoExtrasPost33 post33;
  }
  extras;
};

struct _ResinSoinfoModern
{
  ResinSoinfoHead head;
  ResinSoinfoBody body;
};

struct _ResinSoinfoLegacy23
{
  ResinSoinfoHead head;

#ifndef RESIN_ANDROID_LEGACY_SOINFO
  ElfW(Addr) entry;
#endif
  ResinSoinfoBody body;
};

struct _ResinSoinfoLegacy
{
#ifndef RESIN_ANDROID_LEGACY_SOINFO
  gchar name[128];
#endif

  ResinSoinfoLegacy23 legacy23;
};

struct _ResinSoinfo
{
  union
  {
    ResinSoinfoModern modern;
    ResinSoinfoLegacy23 legacy23;
    ResinSoinfoLegacy legacy;
  };
};

enum _ResinSoinfoFlags
{
  RESIN_SOINFO_LINKED     = 0x00000001,
  RESIN_SOINFO_EXE        = 0x00000004,
  RESIN_SOINFO_GNU_HASH   = 0x00000040,
  RESIN_SOINFO_NEW_FORMAT = 0x40000000,
};

struct _ResinFindDlopenApiContext
{
  ResinElfModule * linker;

  const ResinFunctionSignature * dlopen_signatures;
  gpointer dlopen;

  const ResinFunctionSignature * dlsym_signatures;
  gpointer dlsym;
};

struct _ResinFindDlMutexContext
{
  ResinElfModule * linker;
  pthread_mutex_t * dl_mutex;
};

struct _ResinFindFunctionSignatureContext
{
  ResinAddress match;
  guint num_matches;
};

struct _ResinFunctionSignature
{
  const gchar * signature;
  gint displacement;
};

static gboolean resin_emit_module_from_soinfo (const ResinSoinfoDetails * details,
    ResinEnumerateModulesContext * ctx);
static gpointer resin_create_module_handle (ResinNativeModule * module,
    gpointer user_data);
static gboolean resin_module_is_linked (ResinNativeModule * module);
static void resin_enumerate_soinfo (ResinFoundSoinfoFunc func, gpointer user_data);
static GHashTable * resin_collect_debug_maps (ResinSoinfo * somain);
static void resin_init_soinfo_details (ResinSoinfoDetails * details, ResinSoinfo * si,
    ResinLinkerApi * api, GHashTable ** ranges);
static const gchar * resin_resolve_soinfo_path (ResinSoinfo * si,
    ResinLinkerApi * api, GHashTable ** ranges);

static ResinLinkerApi * resin_linker_api_get (void);
static ResinLinkerApi * resin_linker_api_try_init (void);
static gboolean resin_store_linker_symbol_if_needed (
    const ResinElfSymbolDetails * details, guint * pending);
static gboolean resin_try_find_dlopen_api245_forensically (ResinElfModule * linker,
    ResinLinkerApi * api);
static gboolean resin_try_find_dlopen_api26p_forensically (ResinElfModule * linker,
    ResinLinkerApi * api);
static gboolean resin_store_dlopen_api_if_found_in_section (
    const ResinElfSectionDetails * details, ResinFindDlopenApiContext * ctx);
static gboolean resin_try_find_dl_mutex_forensically (ResinElfModule * linker,
    pthread_mutex_t ** dl_mutex);
static gboolean resin_store_dl_mutex_pointer_if_found_in_section (
    const ResinElfSectionDetails * details, ResinFindDlMutexContext * ctx);
static gboolean resin_try_find_libdl_info_forensically (ResinElfModule * linker,
    ResinSoinfo ** libdl_info);
static gboolean resin_store_libdl_info_pointer_if_found_in_section (
    const ResinElfSectionDetails * details, ResinSoinfo ** libdl_info);
static gboolean resin_try_find_somain_forensically (ResinLinkerApi * api);
static gpointer resin_find_function_by_signature (ResinAddress address, gsize size,
    const ResinFunctionSignature * signatures);
static gboolean resin_store_function_signature_match (ResinAddress address,
    gsize size, ResinFindFunctionSignatureContext * ctx);
static gboolean resin_store_first_scan_match (ResinAddress address, gsize size,
    gpointer user_data);
static ResinSoinfo * resin_solist_get_head_fallback (void);
static ResinSoinfo * resin_solist_get_somain_fallback (void);
#ifdef RESIN_ANDROID_LEGACY_SOINFO
static ResinSoinfoHead * resin_soinfo_get_head (ResinSoinfo * self);
#endif
static ResinSoinfoBody * resin_soinfo_get_body (ResinSoinfo * self);
static gboolean resin_soinfo_is_linker (ResinSoinfo * self);
static ResinSoinfo * resin_soinfo_get_parent (ResinSoinfo * self);
static guint32 resin_soinfo_get_rtld_flags (ResinSoinfo * self);
static const gchar * resin_soinfo_get_realpath (ResinSoinfo * self);
static const char * resin_soinfo_get_path_fallback (ResinSoinfo * self);

static void * resin_call_inner_dlopen (const char * filename, int flags);
static void * resin_call_inner_dlsym (void * handle, const char * symbol);

static const char * resin_libcxx_string_get_data (const ResinLibcxxString * self);

static gboolean resin_android_is_vdso_module_name (const gchar * name);

static ResinLinkerApi resin_dl_api;

static const gchar * resin_magic_linker_export_names_pre_api_level_26[] =
{
  "dlopen",
  "dlsym",
  "dlclose",
  "dlerror",
  NULL
};

static const gchar * resin_magic_linker_export_names_post_api_level_26[] =
{
  NULL
};

/*
 * The following signatures have been tested on:
 *
 * - Xiaomi iRedmi Note 3 running LineageOS 14.1 (Android 7.1.2)
 */

static const ResinFunctionSignature resin_dlopen_signatures_api245[] =
{
#ifdef HAVE_ARM
  {
    "93 46 "        /* mov r11, r2                             */
    "0c 46 "        /* mov r4, r1                              */
    "78 44 "        /* add r0, pc                              */
    "05 68",        /* ldr r5, [r0]                            */
    -12 + 1
  },
#endif
#ifdef HAVE_ARM64
  {
    "f4 4f 04 a9 "  /* stp x20, x19, [sp, #0x40]               */
    "fd 7b 05 a9 "  /* stp x29, x30, [sp, #0x50]               */
    "fd 43 01 91 "  /* add x29, sp, #0x50                      */
    "ff c3 04 d1 "  /* sub sp, sp, #0x130                      */
    "?? ?? ?? ?? "  /* adrp x8, #0xb1000                       */
    "?? ?? ?? ?? "  /* ldr x21, [x8, #0x688]                   */
    "f4 03 02 aa",  /* mov x20, x2                             */
    -16
  },
#endif
  { NULL, 0 }
};

static const ResinFunctionSignature resin_dlsym_signatures_api245[] =
{
#ifdef HAVE_ARM
  {
    "14 46 "        /* mov r4, r2                              */
    "88 46 "        /* mov r8, r1                              */
    "?? ?? "        /* cbz r6, loc_52a6                        */
    "b8 f1 00 0f",  /* cmp.w r8, #0                            */
    -8 + 1
  },
#endif
#ifdef HAVE_ARM64
  {
    "ff c3 01 d1 "  /* sub sp, sp, #0x70                       */
    "f3 03 04 aa "  /* mov x19, x4                             */
    "f4 03 02 aa "  /* mov x20, x2                             */
    "f5 03 01 aa "  /* mov x21, x1                             */
    "e8 03 00 aa",  /* mov x8, x0                              */
    -16
  },
#endif
  { NULL, 0 }
};

/*
 * The following signatures have been tested on:
 *
 * - Pixel 3 running Android 9.0
 */

static const ResinFunctionSignature resin_dlopen_signatures_api26p[] =
{
#ifdef HAVE_ARM
  {
    "0d 46 "        /* mov r5, r1                              */
    "78 44 "        /* add r0, pc                              */
    "?? ?? ?? ?? "  /* bl __dl_pthread_mutex_lock              */
    "?? ?? "        /* ldr r0, =0xbd62a                        */
    "78 44",        /* add r0, pc                              */
    -8 + 1
  },
#endif
#ifdef HAVE_ARM64
  {
    "f3 03 02 aa "  /* mov x19, x2                             */
    "f4 03 01 2a "  /* mov w20, w1                             */
    "f5 03 00 aa "  /* mov x21, x0                             */
    "?? ?? ?? ?? "  /* adrp x0, #0x150000                      */
    "?? ?? ?? ?? "  /* add x0, x0, #0                          */
    "?? ?? ?? ?4 "  /* bl __dl_pthread_mutex_lock              */
    "?? ?? ?? ?? "  /* adrp x0, #0x14f000                      */
    "?? ?? ?? ?? "  /* ldr x0, [x0, #0x840]                    */
    "?? ?? ?? ?4 "  /* bl __dl__ZN12LinkerLogger10ResetStateEv */
    "e0 03 15 aa ", /* mov x0, x21                             */
    -16
  },
#endif
  { NULL, 0 }
};

static const ResinFunctionSignature resin_dlsym_signatures_api26p[] =
{
#ifdef HAVE_ARM
  {
    "1c 46 "        /* mov r4, r3                              */
    "15 46 "        /* mov r5, r2                              */
    "0e 46 "        /* mov r6, r1                              */
    "78 44 "        /* add r0, pc                              */
    "?? ?? ?? ?? "  /* bl __dl_pthread_mutex_lock              */
    "?? ?? "        /* ldr r0, =0xbd5ce                        */
    "78 44 "        /* add r0, pc                              */
    "00 68 "        /* ldr r0, [r0]                            */
    "?? ?? ?? ?? "  /* bl __dl__ZN12LinkerLogger10ResetStateEv */
    "02 a8",        /* add r0, sp, #8                          */
    -8 + 1
  },
#endif
#ifdef HAVE_ARM64
  {
    "fd c3 00 91 "  /* add x29, sp, #0x30                      */
    "f3 03 03 aa "  /* mov x19, x3                             */
    "f4 03 02 aa "  /* mov x20, x2                             */
    "f5 03 01 aa "  /* mov x21, x1                             */
    "f6 03 00 aa "  /* mov x22, x0                             */
    "?? ?? ?? ?? "  /* adrp x0, #0x150000                      */
    "?? ?? ?? ?? "  /* add x0, x0, #0                          */
    "?? ?? ?? ?4 "  /* bl __dl_pthread_mutex_lock              */
    "?? ?? ?? ?? "  /* adrp x0, #0x14f000                      */
    "?? ?? ?? ?? "  /* ldr x0, [x0, #0x840]                    */
    "?? ?? ?? ?4 "  /* bl __dl__ZN12LinkerLogger10ResetStateEv */
    "e4 23 00 91",  /* add x4, sp, #8                          */
    -16
  },
#endif
  { NULL, 0 }
};

ResinAndroidLinkerFlavor
resin_android_get_linker_flavor (void)
{
#if defined (HAVE_ARM) || defined (HAVE_ARM64)
  static ResinAndroidLinkerFlavor cached_flavor = -1;

  if (cached_flavor == -1)
  {
    gchar * info = NULL;

    g_file_get_contents ("/sys/devices/system/cpu/modalias", &info, NULL, NULL);

    cached_flavor = (info != NULL && strstr (info, "x86") != NULL)
        ? RESIN_ANDROID_LINKER_EMULATED
        : RESIN_ANDROID_LINKER_NATIVE;

    g_free (info);
  }

  return cached_flavor;
#else
  return RESIN_ANDROID_LINKER_NATIVE;
#endif
}

guint
resin_android_get_api_level (void)
{
  static guint cached_api_level = G_MAXUINT;

  if (cached_api_level == G_MAXUINT)
  {
    gchar sdk_version[PROP_VALUE_MAX];

    __system_property_get ("ro.build.version.sdk", sdk_version);

    cached_api_level = atoi (sdk_version);
  }

  return cached_api_level;
}

static gboolean
resin_android_is_api33_or_newer (void)
{
  static gboolean is_api33_or_newer;
  static gboolean initialized = FALSE;

  if (!initialized)
  {
    if (resin_android_get_api_level () >= 33)
    {
      is_api33_or_newer = TRUE;
    }
    else
    {
      gchar codename[PROP_VALUE_MAX];

      __system_property_get ("ro.build.version.codename", codename);

      is_api33_or_newer = strcmp (codename, "Tiramisu") == 0;
    }

    initialized = TRUE;
  }

  return is_api33_or_newer;
}

gboolean
resin_android_is_linker_module_name (const gchar * name)
{
  ResinModule * linker;

  linker = resin_android_get_linker_module ();

  if (name[0] != '/')
    return strcmp (name, resin_module_get_name (linker)) == 0;

  return strcmp (name, resin_module_get_path (linker)) == 0;
}

ResinModule *
resin_android_get_linker_module (void)
{
  return _resin_query_program_modules ()->interpreter;
}

const gchar **
resin_android_get_magic_linker_export_names (void)
{
  return (resin_android_get_api_level () < 26)
      ? resin_magic_linker_export_names_pre_api_level_26
      : resin_magic_linker_export_names_post_api_level_26;
}

gboolean
resin_android_try_resolve_magic_export (const gchar * module_name,
                                      const gchar * symbol_name,
                                      ResinAddress * result)
{
  const gchar ** magic_exports;
  guint i;

  magic_exports = resin_android_get_magic_linker_export_names ();
  if (magic_exports[0] == NULL)
    return FALSE;

  if (module_name == NULL || !resin_android_is_linker_module_name (module_name))
    return FALSE;

  for (i = 0; magic_exports[i] != NULL; i++)
  {
    if (strcmp (symbol_name, magic_exports[i]) == 0)
    {
      *result = RESIN_ADDRESS (dlsym (RTLD_DEFAULT, symbol_name));
      return TRUE;
    }
  }

  return FALSE;
}

void
resin_android_enumerate_modules (ResinFoundModuleFunc func,
                               gpointer user_data)
{
  ResinEnumerateModulesContext ctx;

  ctx.func = func;
  ctx.user_data = user_data;

  resin_enumerate_soinfo ((ResinFoundSoinfoFunc) resin_emit_module_from_soinfo, &ctx);
}

static gboolean
resin_emit_module_from_soinfo (const ResinSoinfoDetails * details,
                             ResinEnumerateModulesContext * ctx)
{
  ResinSoinfoBody * sb = details->body;
  ResinMemoryRange range;
  ResinHandleContext * hc;
  ResinNativeModule * module;
  gboolean carry_on;

  if (resin_android_is_vdso_module_name (details->path))
    return TRUE;

  if (resin_soinfo_is_linker (details->si))
    return ctx->func (resin_android_get_linker_module (), ctx->user_data);

  hc = g_new (ResinHandleContext, 1);
  hc->flags = RTLD_LAZY;
  hc->caller_address = GSIZE_TO_POINTER (sb->base);

  if ((sb->flags & RESIN_SOINFO_NEW_FORMAT) != 0)
  {
    ResinSoinfo * parent;

    if (sb->version >= 1)
      hc->flags = resin_soinfo_get_rtld_flags (details->si);

    parent = resin_soinfo_get_parent (details->si);
    if (parent != NULL)
    {
      hc->caller_address =
          GSIZE_TO_POINTER (resin_soinfo_get_body (parent)->base);
    }
  }

  if (resin_android_get_api_level () >= 21)
  {
    hc->flags |= RTLD_NOLOAD;
  }

  range.base_address = sb->base;
  range.size = sb->size;

  module = _resin_native_module_make (details->path, &range,
      resin_create_module_handle, hc, g_free, (GDestroyNotify) dlclose);

  carry_on = ctx->func (RESIN_MODULE (module), ctx->user_data);

  g_object_unref (module);

  return carry_on;
}

static gpointer
resin_create_module_handle (ResinNativeModule * module,
                          gpointer user_data)
{
  ResinHandleContext * hc = user_data;
  ResinLinkerApi * api;

  if (!resin_module_is_linked (module))
    return NULL;

  api = resin_linker_api_get ();

  if (api->dlopen != NULL)
  {
    /* API level >= 26 (Android >= 8.0) */
    return api->dlopen (module->path, hc->flags, hc->caller_address);
  }
  else if (api->do_dlopen != NULL)
  {
    /* API level >= 24 (Android >= 7.0) */
    return api->do_dlopen (module->path, hc->flags, NULL, hc->caller_address);
  }
  else
  {
    return dlopen (module->path, hc->flags);
  }
}

static gboolean
resin_module_is_linked (ResinNativeModule * module)
{
  gboolean linked = FALSE;
  ResinLinkerApi * api;
  ResinSoinfo * si, * next;

  api = resin_linker_api_get ();

  pthread_mutex_lock (api->dl_mutex);

  next = NULL;
  for (si = api->solist_get_head (); si != NULL; si = next)
  {
    ResinSoinfoBody * sb = resin_soinfo_get_body (si);

    if (sb->base == module->range.base_address)
    {
      linked = (sb->flags & RESIN_SOINFO_LINKED) != 0;
      break;
    }

    next = sb->next;
  }

  pthread_mutex_unlock (api->dl_mutex);

  return linked;
}

static void
resin_enumerate_soinfo (ResinFoundSoinfoFunc func,
                      gpointer user_data)
{
  ResinLinkerApi * api;
  ResinSoinfo * somain, * sovdso, * solinker, * si, * next;
  GHashTable * debug_maps, * ranges;
  ResinSoinfoDetails details;
  gboolean carry_on;

  api = resin_linker_api_get ();

  pthread_mutex_lock (api->dl_mutex);

  somain = api->solist_get_somain ();
  sovdso = NULL;
  solinker = NULL;

  debug_maps = resin_collect_debug_maps (somain);

  ranges = NULL;

  resin_init_soinfo_details (&details, somain, api, &ranges);
  carry_on = func (&details, user_data);

  next = NULL;
  for (si = api->solist_get_head (); carry_on && si != NULL; si = next)
  {
    resin_init_soinfo_details (&details, si, api, &ranges);

    if (si == somain)
      goto skip;

    if (resin_android_is_vdso_module_name (details.path))
    {
      sovdso = si;
      goto skip;
    }

    if (resin_android_is_linker_module_name (details.path))
    {
      solinker = si;
      goto skip;
    }

    if (!g_hash_table_contains (debug_maps, &details.body->link_map_head))
      goto skip;

    carry_on = func (&details, user_data);

skip:
    next = details.body->next;
  }

  if (carry_on && sovdso != NULL)
  {
    resin_init_soinfo_details (&details, sovdso, api, &ranges);
    carry_on = func (&details, user_data);
  }

  if (carry_on && solinker != NULL)
  {
    resin_init_soinfo_details (&details, solinker, api, &ranges);
    carry_on = func (&details, user_data);
  }

  pthread_mutex_unlock (api->dl_mutex);

  g_hash_table_unref (debug_maps);

  if (ranges != NULL)
    g_hash_table_unref (ranges);
}

static GHashTable *
resin_collect_debug_maps (ResinSoinfo * somain)
{
  GHashTable * maps;
  struct link_map * map;

  maps = g_hash_table_new (NULL, NULL);

  for (map = &resin_soinfo_get_body (somain)->link_map_head;
      map != NULL;
      map = map->l_next)
  {
    g_hash_table_add (maps, map);
  }

  return maps;
}

static void
resin_init_soinfo_details (ResinSoinfoDetails * details,
                         ResinSoinfo * si,
                         ResinLinkerApi * api,
                         GHashTable ** ranges)
{
  details->path = resin_resolve_soinfo_path (si, api, ranges);
  details->si = si;
  details->body = resin_soinfo_get_body (si);
  details->api = api;
}

static const gchar *
resin_resolve_soinfo_path (ResinSoinfo * si,
                         ResinLinkerApi * api,
                         GHashTable ** ranges)
{
  const gchar * result = NULL;

  if (api->soinfo_get_path != NULL)
  {
    result = api->soinfo_get_path (si);

    if (strcmp (result, "[vdso]") == 0)
      result = RESIN_ANDROID_VDSO_MODULE_NAME;
    else if (strcmp (result, "libdl.so") == 0)
      result = resin_module_get_path (resin_android_get_linker_module ());
    else if (result[0] != '/')
      result = NULL;
  }
  else if (resin_soinfo_is_linker (si))
  {
    result = resin_module_get_path (resin_android_get_linker_module ());
  }

  if (result == NULL)
  {
    ResinLinuxNamedRange * range;

    if (*ranges == NULL)
    {
      *ranges = resin_linux_collect_named_ranges ();
    }

    range = g_hash_table_lookup (*ranges,
        GSIZE_TO_POINTER (resin_soinfo_get_body (si)->base));

    result = (range != NULL) ? range->name : "<unknown>";
  }

  return result;
}

static ResinLinkerApi *
resin_linker_api_get (void)
{
  static GOnce once = G_ONCE_INIT;

  g_once (&once, (GThreadFunc) resin_linker_api_try_init, NULL);

  if (once.retval == NULL)
    resin_panic ("Unsupported Android linker; please file a bug");

  return once.retval;
}

static ResinLinkerApi *
resin_linker_api_try_init (void)
{
  ResinElfModule * linker;
  guint api_level, pending;
  gboolean got_dlopen_api245, got_dlopen_api26p;

  linker = _resin_native_module_get_elf_module (
      RESIN_NATIVE_MODULE (resin_android_get_linker_module ()));

  api_level = resin_android_get_api_level ();

  pending = 6;
  resin_elf_module_enumerate_symbols (linker,
      (ResinFoundElfSymbolFunc) resin_store_linker_symbol_if_needed, &pending);

  got_dlopen_api245 =
      (resin_dl_api.do_dlopen != NULL) && (resin_dl_api.do_dlsym != NULL);
  got_dlopen_api26p =
      (resin_dl_api.dlopen != NULL) && (resin_dl_api.dlsym != NULL);

  if (api_level >= 24)
  {
    if (api_level < 26 && (got_dlopen_api245 ||
        resin_try_find_dlopen_api245_forensically (linker, &resin_dl_api)))
    {
      pending -= 2;
    }
    else if (api_level >= 26 && !got_dlopen_api26p &&
        resin_try_find_dlopen_api26p_forensically (linker, &resin_dl_api))
    {
      pending -= 2;
    }
  }
  else if (!got_dlopen_api245 && !got_dlopen_api26p)
  {
    pending -= 2;
  }

  if (resin_dl_api.dl_mutex == NULL &&
      resin_try_find_dl_mutex_forensically (linker, &resin_dl_api.dl_mutex))
  {
    pending--;
  }

  if (resin_dl_api.solist_get_head == NULL &&
      (resin_dl_api.solist != NULL || resin_dl_api.libdl_info != NULL ||
       resin_try_find_libdl_info_forensically (linker, &resin_dl_api.libdl_info)))
  {
    resin_dl_api.solist_get_head = resin_solist_get_head_fallback;
    pending--;
  }

  if (resin_dl_api.solist_get_somain == NULL &&
      (resin_dl_api.somain != NULL ||
       resin_try_find_somain_forensically (&resin_dl_api)))
  {
    resin_dl_api.solist_get_somain = resin_solist_get_somain_fallback;
    pending--;
  }

  if (resin_dl_api.soinfo_get_path == NULL)
  {
    if (api_level >= 24)
    {
      resin_dl_api.soinfo_get_path = resin_soinfo_get_path_fallback;
    }

    pending--;
  }

  resin_dl_api.trusted_caller = RESIN_FUNCPTR_TO_POINTER (open);

  return (pending == 0) ? &resin_dl_api : NULL;
}

#define RESIN_TRY_ASSIGN(field_name, symbol_name) \
    _RESIN_TRY_ASSIGN (field_name, symbol_name, 1)
#define RESIN_TRY_ASSIGN_OPTIONAL(field_name, symbol_name) \
    _RESIN_TRY_ASSIGN (field_name, symbol_name, 0)
#define _RESIN_TRY_ASSIGN(field_name, symbol_name, pending_delta) \
    G_STMT_START \
    { \
      if (resin_dl_api.field_name == NULL && \
          strcmp (details->name, symbol_name) == 0) \
      { \
        resin_dl_api.field_name = GSIZE_TO_POINTER (details->address); \
        *pending -= pending_delta; \
        goto beach; \
      } \
    } \
    G_STMT_END

static gboolean
resin_store_linker_symbol_if_needed (const ResinElfSymbolDetails * details,
                                   guint * pending)
{
  /* Restricted dlopen() implemented in API level >= 26 (Android >= 8.0). */
  RESIN_TRY_ASSIGN (dlopen, "__dl___loader_dlopen");       /* >= 28 */
  RESIN_TRY_ASSIGN (dlsym, "__dl___loader_dlvsym");        /* >= 28 */
  RESIN_TRY_ASSIGN (dlopen, "__dl__Z8__dlopenPKciPKv");    /* >= 26 */
  RESIN_TRY_ASSIGN (dlsym, "__dl__Z8__dlvsymPvPKcS1_PKv"); /* >= 26 */
  /* Namespaces implemented in API level >= 24 (Android >= 7.0). */
  RESIN_TRY_ASSIGN_OPTIONAL (do_dlopen,
      "__dl__Z9do_dlopenPKciPK17android_dlextinfoPv");
  RESIN_TRY_ASSIGN_OPTIONAL (do_dlsym, "__dl__Z8do_dlsymPvPKcS1_S_PS_");

  RESIN_TRY_ASSIGN (dl_mutex, "__dl__ZL10g_dl_mutex"); /* >= 21 */
  RESIN_TRY_ASSIGN (dl_mutex, "__dl__ZL8gDlMutex");    /*  < 21 */

  RESIN_TRY_ASSIGN (solist_get_head, "__dl__Z15solist_get_headv"); /* >= 26 */
  RESIN_TRY_ASSIGN_OPTIONAL (solist, "__dl__ZL6solist");           /* >= 21 */
  RESIN_TRY_ASSIGN_OPTIONAL (libdl_info, "__dl_libdl_info");       /*  < 21 */

  RESIN_TRY_ASSIGN (solist_get_somain, "__dl__Z17solist_get_somainv"); /* >= 26 */
  RESIN_TRY_ASSIGN_OPTIONAL (somain, "__dl__ZL6somain");               /* "any" */

  /*
   * Realpath getter implemented in API level >= 23+ (6.0+), but may have
   * been inlined.
   */
  RESIN_TRY_ASSIGN (soinfo_get_path, "__dl__ZNK6soinfo12get_realpathEv");

beach:
  return *pending != 0;
}

#undef RESIN_TRY_ASSIGN
#undef RESIN_TRY_ASSIGN_OPTIONAL
#undef _RESIN_TRY_ASSIGN

static gboolean
resin_try_find_dlopen_api245_forensically (ResinElfModule * linker,
                                         ResinLinkerApi * api)
{
  ResinFindDlopenApiContext ctx;

  ctx.linker = linker;

  ctx.dlopen_signatures = resin_dlopen_signatures_api245;
  ctx.dlopen = NULL;

  ctx.dlsym_signatures = resin_dlsym_signatures_api245;
  ctx.dlsym = NULL;

  resin_elf_module_enumerate_sections (linker,
      (ResinFoundElfSectionFunc) resin_store_dlopen_api_if_found_in_section,
      &ctx);

  if (ctx.dlopen == NULL || ctx.dlsym == NULL)
    return FALSE;

  api->do_dlopen = ctx.dlopen;
  api->do_dlsym = ctx.dlsym;

  return TRUE;
}

static gboolean
resin_try_find_dlopen_api26p_forensically (ResinElfModule * linker,
                                         ResinLinkerApi * api)
{
  ResinFindDlopenApiContext ctx;

  ctx.linker = linker;

  ctx.dlopen_signatures = resin_dlopen_signatures_api26p;
  ctx.dlopen = NULL;

  ctx.dlsym_signatures = resin_dlsym_signatures_api26p;
  ctx.dlsym = NULL;

  resin_elf_module_enumerate_sections (linker,
      (ResinFoundElfSectionFunc) resin_store_dlopen_api_if_found_in_section,
      &ctx);

  if (ctx.dlopen == NULL || ctx.dlsym == NULL)
    return FALSE;

  api->dlopen = ctx.dlopen;
  api->dlsym = ctx.dlsym;

  return TRUE;
}

static gboolean
resin_store_dlopen_api_if_found_in_section (const ResinElfSectionDetails * details,
                                          ResinFindDlopenApiContext * ctx)
{
  if (strcmp (details->name, ".text") != 0)
    return TRUE;

  ctx->dlopen = resin_find_function_by_signature (details->address, details->size,
      ctx->dlopen_signatures);

  ctx->dlsym = resin_find_function_by_signature (details->address, details->size,
      ctx->dlsym_signatures);

  return FALSE;
}

static gboolean
resin_try_find_dl_mutex_forensically (ResinElfModule * linker,
                                    pthread_mutex_t ** dl_mutex)
{
  ResinFindDlMutexContext ctx;

  ctx.linker = linker;
  ctx.dl_mutex = NULL;

  resin_elf_module_enumerate_sections (linker,
      (ResinFoundElfSectionFunc) resin_store_dl_mutex_pointer_if_found_in_section,
      &ctx);

  *dl_mutex = ctx.dl_mutex;

  return *dl_mutex != NULL;
}

static gboolean
resin_store_dl_mutex_pointer_if_found_in_section (
    const ResinElfSectionDetails * details,
    ResinFindDlMutexContext * ctx)
{
  ResinMemoryRange range;
  ResinMatchPattern * pattern;
  gpointer mutex_in_file;

  if (strcmp (details->name, ".data") != 0)
    return TRUE;

  range.base_address = RESIN_ADDRESS (
      resin_elf_module_get_file_data (ctx->linker, NULL)) + details->offset;
  range.size = details->size;

  pattern = resin_match_pattern_new_from_string ("00 40 00 00");

  mutex_in_file = NULL;
  resin_memory_scan (&range, pattern, resin_store_first_scan_match, &mutex_in_file);

  if (mutex_in_file != NULL)
  {
    ctx->dl_mutex = GSIZE_TO_POINTER (
        details->address + (RESIN_ADDRESS (mutex_in_file) - range.base_address));
  }

  resin_match_pattern_unref (pattern);

  return FALSE;
}

static gboolean
resin_try_find_libdl_info_forensically (ResinElfModule * linker,
                                      ResinSoinfo ** libdl_info)
{
  *libdl_info = NULL;

  resin_elf_module_enumerate_sections (linker,
      (ResinFoundElfSectionFunc) resin_store_libdl_info_pointer_if_found_in_section,
      libdl_info);

  return *libdl_info != NULL;
}

static gboolean
resin_store_libdl_info_pointer_if_found_in_section (
    const ResinElfSectionDetails * details,
    ResinSoinfo ** libdl_info)
{
  ResinMemoryRange range;
  ResinMatchPattern * pattern;

  range.base_address = details->address;
  range.size = details->size;

  if (strcmp (details->name, ".data") == 0)
  {
    pattern = resin_match_pattern_new_from_string ("6c 69 62 64 6c 2e 73 6f 00");
    resin_memory_scan (&range, pattern, resin_store_first_scan_match, libdl_info);
    resin_match_pattern_unref (pattern);
  }
  else if (strcmp (details->name, ".bss") == 0)
  {
    guint offset;

    for (offset = 0;
        offset <= details->size - sizeof (ResinSoinfo);
        offset += sizeof (gpointer))
    {
      ResinSoinfo * si = GSIZE_TO_POINTER (details->address + offset);
      ResinSoinfoBody * sb;

      sb = resin_soinfo_get_body (si);

      if ((sb->flags & ~RESIN_SOINFO_GNU_HASH) ==
          (RESIN_SOINFO_NEW_FORMAT | RESIN_SOINFO_LINKED))
      {
        *libdl_info = si;
        break;
      }
    }
  }

  return *libdl_info == NULL;
}

static gboolean
resin_try_find_somain_forensically (ResinLinkerApi * api)
{
  ResinSoinfo * si, * next;

  if (api->dl_mutex == NULL || api->solist_get_head == NULL)
    return FALSE;

  pthread_mutex_lock (api->dl_mutex);

  next = NULL;
  for (si = api->solist_get_head (); si != NULL; si = next)
  {
    ResinSoinfoBody * sb = resin_soinfo_get_body (si);

    if ((sb->flags & RESIN_SOINFO_EXE) != 0)
    {
      api->somain_node = si;
      break;
    }

    next = sb->next;
  }

  pthread_mutex_unlock (api->dl_mutex);

  return api->somain_node != NULL;
}

static gpointer
resin_find_function_by_signature (ResinAddress address,
                                gsize size,
                                const ResinFunctionSignature * signatures)
{
  ResinFindFunctionSignatureContext ctx;
  ResinMemoryRange range;
  const ResinFunctionSignature * s;

  range.base_address = address;
  range.size = size;

  for (s = signatures; s->signature != NULL; s++)
  {
    ResinMatchPattern * pattern;

    ctx.match = 0;
    ctx.num_matches = 0;

    pattern = resin_match_pattern_new_from_string (s->signature);

    resin_memory_scan (&range, pattern,
        (ResinMemoryScanMatchFunc) resin_store_function_signature_match, &ctx);

    resin_match_pattern_unref (pattern);

    if (ctx.num_matches == 1)
      return GSIZE_TO_POINTER (ctx.match + s->displacement);
  }

  return NULL;
}

static gboolean
resin_store_function_signature_match (ResinAddress address,
                                    gsize size,
                                    ResinFindFunctionSignatureContext * ctx)
{
  ctx->match = address;
  ctx->num_matches++;

  return TRUE;
}

static gboolean
resin_store_first_scan_match (ResinAddress address,
                            gsize size,
                            gpointer user_data)
{
  gpointer * match = user_data;

  *match = GSIZE_TO_POINTER (address);

  return FALSE;
}

static ResinSoinfo *
resin_solist_get_head_fallback (void)
{
  return (resin_dl_api.solist != NULL)
      ? *resin_dl_api.solist
      : resin_dl_api.libdl_info;
}

static ResinSoinfo *
resin_solist_get_somain_fallback (void)
{
  return (resin_dl_api.somain != NULL)
      ? *resin_dl_api.somain
      : resin_dl_api.somain_node;
}

#ifdef RESIN_ANDROID_LEGACY_SOINFO

static ResinSoinfoHead *
resin_soinfo_get_head (ResinSoinfo * self)
{
  guint api_level = resin_android_get_api_level ();
  if (api_level >= 26)
    return &self->modern.head;
  else if (api_level >= 23)
    return &self->legacy23.head;
  else
    return &self->legacy.legacy23.head;
}

#endif

static ResinSoinfoBody *
resin_soinfo_get_body (ResinSoinfo * self)
{
  guint api_level = resin_android_get_api_level ();
  if (api_level >= 26)
    return &self->modern.body;
  else if (api_level >= 23)
    return &self->legacy23.body;
  else
    return &self->legacy.legacy23.body;
}

static gboolean
resin_soinfo_is_linker (ResinSoinfo * self)
{
  ElfW(Addr) base;
  ResinAddress linker_base;

  base = resin_soinfo_get_body (self)->base;

  if (base == 0)
    return TRUE;

  linker_base =
      resin_module_get_range (resin_android_get_linker_module ())->base_address;

  return base == linker_base;
}

static ResinSoinfo *
resin_soinfo_get_parent (ResinSoinfo * self)
{
  ResinSoinfoBody * sb;
  ResinSoinfoListEntry * entry;

  sb = resin_soinfo_get_body (self);

  if (resin_android_is_api33_or_newer ())
  {
    ResinSoinfoListHeader * header = sb->extras.post33.parents.header;

    if (header == NULL)
      return NULL;

    entry = header->head;
  }
  else
  {
    entry = sb->extras.pre33.parents.head;
  }

  if (entry == NULL)
    return NULL;

  return entry->element;
}

static guint32
resin_soinfo_get_rtld_flags (ResinSoinfo * self)
{
  ResinSoinfoBody * sb = resin_soinfo_get_body (self);

  if (resin_android_is_api33_or_newer ())
    return sb->extras.post33.rtld_flags;
  else
    return sb->extras.pre33.rtld_flags;
}

static const gchar *
resin_soinfo_get_realpath (ResinSoinfo * self)
{
  ResinSoinfoBody * sb;
  ResinLibcxxString * str;

  sb = resin_soinfo_get_body (self);

  str = resin_android_is_api33_or_newer ()
      ? &sb->extras.post33.realpath
      : &sb->extras.pre33.realpath;

  return resin_libcxx_string_get_data (str);
}

static const char *
resin_soinfo_get_path_fallback (ResinSoinfo * self)
{
#ifdef RESIN_ANDROID_LEGACY_SOINFO
  ResinSoinfoBody * sb = resin_soinfo_get_body (self);

  if ((sb->flags & RESIN_SOINFO_NEW_FORMAT) != 0 && sb->version >= 2)
    return resin_soinfo_get_realpath (self);
  else
    return resin_soinfo_get_head (self)->old_name;
#else
  return resin_soinfo_get_realpath (self);
#endif
}

gboolean
resin_android_find_unrestricted_dlopen (ResinGenericDlopenImpl * generic_dlopen)
{
  if (!resin_android_find_unrestricted_linker_api (NULL))
    return FALSE;

  *generic_dlopen = resin_call_inner_dlopen;

  return TRUE;
}

gboolean
resin_android_find_unrestricted_dlsym (ResinGenericDlsymImpl * generic_dlsym)
{
  if (!resin_android_find_unrestricted_linker_api (NULL))
    return FALSE;

  *generic_dlsym = resin_call_inner_dlsym;

  return TRUE;
}

gboolean
resin_android_find_unrestricted_linker_api (ResinAndroidUnrestrictedLinkerApi * api)
{
  ResinLinkerApi * private_api;

  private_api = resin_linker_api_get ();

  if (private_api->dlopen == NULL)
    return FALSE;

  if (api != NULL)
  {
    api->dlopen = private_api->dlopen;
    api->dlsym = private_api->dlsym;
  }

  return TRUE;
}

static void *
resin_call_inner_dlopen (const char * filename,
                       int flags)
{
  return resin_dl_api.dlopen (filename, flags, resin_dl_api.trusted_caller);
}

static void *
resin_call_inner_dlsym (void * handle,
                      const char * symbol)
{
  return resin_dl_api.dlsym (handle, symbol, NULL, resin_dl_api.trusted_caller);
}

static const char *
resin_libcxx_string_get_data (const ResinLibcxxString * self)
{
  gboolean is_tiny;

  is_tiny = (self->tiny.size & 1) == 0;

  return is_tiny ? self->tiny.data : self->huge.data;
}

static gboolean
resin_android_is_vdso_module_name (const gchar * name)
{
  return strcmp (name, RESIN_ANDROID_VDSO_MODULE_NAME) == 0;
}
