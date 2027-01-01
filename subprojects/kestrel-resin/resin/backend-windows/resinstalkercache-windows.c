/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinstalkercache-priv.h"

#include "resinmemory-priv.h"

#include <windows.h>
#include <psapi.h>

#define RESIN_MODULE_DIGEST_INITIAL G_GUINT64_CONSTANT (0xcbf29ce484222325)
#define RESIN_MODULE_DIGEST_PRIME   G_GUINT64_CONSTANT (0x100000001b3)
#define RESIN_MAX_DEBUG_DIRECTORIES 16
#define RESIN_CODEVIEW_PDB70_SIGNATURE 0x53445352
#define RESIN_CODEVIEW_IDENTITY_TAG G_GUINT64_CONSTANT (0x736473722d6d7567)
#define RESIN_FILE_IDENTITY_TAG     G_GUINT64_CONSTANT (0x656c69662d6d7567)
#define RESIN_GLOBALROOT_PREFIX L"\\\\?\\GLOBALROOT"
#define RESIN_GLOBALROOT_PREFIX_LENGTH (G_N_ELEMENTS (RESIN_GLOBALROOT_PREFIX) - 1)
#define RESIN_MAPPED_FILE_NAME_CAPACITY 1024
#define RESIN_STALKER_CACHE_FS_SHARE_ALL \
    (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
#define RESIN_STALKER_CACHE_FS_LOCK_OFFSET (G_GUINT64_CONSTANT (1) << 62)
#define RESIN_NEAR_VIEW_MAX_DISTANCE ((gsize) G_MAXINT32)

typedef struct _ResinTeb ResinTeb;
typedef struct _ResinPeb ResinPeb;
typedef struct _ResinPebLdrData ResinPebLdrData;
typedef struct _ResinLdrDataTableEntry ResinLdrDataTableEntry;
typedef struct _ResinLdrCursor ResinLdrCursor;
typedef struct _ResinCodeViewInfo ResinCodeViewInfo;
typedef struct _ResinCodeViewIdentity ResinCodeViewIdentity;
typedef struct _ResinFileIdentity ResinFileIdentity;
typedef VOID (CALLBACK * ResinDllNotificationFunc) (ULONG reason,
    gconstpointer data, gpointer context);
typedef LONG (NTAPI * ResinLdrRegisterDllNotificationFunc) (ULONG flags,
    ResinDllNotificationFunc func, gpointer context, gpointer * cookie);
typedef LONG (NTAPI * ResinLdrUnregisterDllNotificationFunc) (gpointer cookie);
typedef LONG (NTAPI * ResinRtlGetVersionFunc) (RTL_OSVERSIONINFOW * info);

struct _ResinTeb
{
  NT_TIB tib;
  gpointer environment_pointer;
  gpointer client_id[2];
  gpointer active_rpc_handle;
  gpointer thread_local_storage_pointer;
  ResinPeb * process_environment_block;
};

struct _ResinPeb
{
  BOOLEAN inherited_address_space;
  BOOLEAN read_image_file_exec_options;
  BOOLEAN being_debugged;
  BOOLEAN bit_field;
  HANDLE mutant;
  gpointer image_base_address;
  ResinPebLdrData * ldr;
};

struct _ResinPebLdrData
{
  ULONG length;
  BOOLEAN initialized;
  gpointer ss_handle;
  LIST_ENTRY in_load_order_module_list;
};

struct _ResinLdrDataTableEntry
{
  LIST_ENTRY in_load_order_links;
  LIST_ENTRY in_memory_order_links;
  LIST_ENTRY in_initialization_order_links;
  gpointer dll_base;
  gpointer entry_point;
  ULONG size_of_image;
};

struct _ResinLdrCursor
{
  const LIST_ENTRY * head;
  const LIST_ENTRY * current;
  const LIST_ENTRY * next;
  gboolean torn;
};

struct _ResinCodeViewInfo
{
  guint32 signature;
  guint8 guid[16];
  guint32 age;
};

struct _ResinCodeViewIdentity
{
  guint64 tag;
  guint8 guid[16];
  guint64 age;
};

struct _ResinFileIdentity
{
  guint64 tag;
  guint64 volume_serial_number;
  guint64 file_index;
  guint64 size;
  guint64 creation_time;
  guint64 last_write_time;
};

struct _ResinStalkerCacheModuleTracker
{
  const LIST_ENTRY * modules;

  gpointer notification_cookie;
  volatile gint notification_count;
  gint seen_notification_count;

  guint module_count;
  guint64 module_digest;
};

static VOID CALLBACK resin_stalker_cache_module_tracker_on_dll_notification (
    ULONG reason, gconstpointer data, gpointer context);
static gboolean resin_stalker_cache_module_tracker_measure (
    ResinStalkerCacheModuleTracker * self, guint * count, guint64 * digest);
static void resin_ldr_cursor_init (ResinLdrCursor * self, const LIST_ENTRY * head);
static gboolean resin_ldr_cursor_next (ResinLdrCursor * self,
    ResinLdrDataTableEntry * entry);
static guint64 resin_mix_module_digest (guint64 digest,
    const LIST_ENTRY * link, const ResinLdrDataTableEntry * entry);
static gboolean resin_identify_image (gconstpointer base, guint8 * id);
static gboolean resin_read_codeview_identity (gconstpointer base,
    const IMAGE_NT_HEADERS * nt, guint8 * id);
static gboolean resin_identify_mapped_module (ResinAddress base, guint8 * id);
static gboolean resin_widen_path (const gchar * path, WCHAR * wide_path);
static gboolean resin_delete_file (const WCHAR * path);
static gboolean resin_file_is_delete_pending (const WCHAR * path);
static void resin_overlapped_init (OVERLAPPED * overlapped, guint64 offset);
static gpointer resin_find_free_area_near (gpointer address, gsize size,
    const SYSTEM_INFO * info);

extern IMAGE_DOS_HEADER __ImageBase;

ResinStalkerCacheModuleTracker *
_resin_stalker_cache_module_tracker_new (void)
{
  ResinStalkerCacheModuleTracker * self;
  const ResinTeb * teb;
  ResinLdrRegisterDllNotificationFunc register_notification;

  self = g_new0 (ResinStalkerCacheModuleTracker, 1);

  teb = (const ResinTeb *) NtCurrentTeb ();
  self->modules =
      &teb->process_environment_block->ldr->in_load_order_module_list;

  self->seen_notification_count = -1;
  register_notification = (ResinLdrRegisterDllNotificationFunc) GetProcAddress (
      GetModuleHandleW (L"ntdll.dll"), "LdrRegisterDllNotification");
  if (register_notification != NULL)
  {
    register_notification (0,
        resin_stalker_cache_module_tracker_on_dll_notification, self,
        &self->notification_cookie);
  }

  return self;
}

void
_resin_stalker_cache_module_tracker_free (ResinStalkerCacheModuleTracker * self)
{
  if (self->notification_cookie != NULL)
  {
    ResinLdrUnregisterDllNotificationFunc unregister_notification;

    unregister_notification = (ResinLdrUnregisterDllNotificationFunc)
        GetProcAddress (GetModuleHandleW (L"ntdll.dll"),
            "LdrUnregisterDllNotification");
    unregister_notification (self->notification_cookie);
  }

  g_free (self);
}

static VOID CALLBACK
resin_stalker_cache_module_tracker_on_dll_notification (ULONG reason,
                                                      gconstpointer data,
                                                      gpointer context)
{
  ResinStalkerCacheModuleTracker * self = context;

  g_atomic_int_inc (&self->notification_count);
}

gboolean
_resin_stalker_cache_module_tracker_has_changed (
    ResinStalkerCacheModuleTracker * self)
{
  guint count;
  guint64 digest;

  if (self->notification_cookie != NULL)
  {
    return g_atomic_int_get (&self->notification_count) !=
        self->seen_notification_count;
  }

  if (!resin_stalker_cache_module_tracker_measure (self, &count, &digest))
    return FALSE;

  return count != self->module_count || digest != self->module_digest;
}

gboolean
_resin_stalker_cache_module_tracker_enumerate_modules (
    ResinStalkerCacheModuleTracker * self,
    ResinFoundStalkerCacheModuleFunc func,
    gpointer user_data)
{
  gint notification_count;
  guint count, count_after;
  guint64 digest, digest_after;
  ResinLdrCursor cursor;
  ResinLdrDataTableEntry entry;

  notification_count = g_atomic_int_get (&self->notification_count);

  count = 0;
  digest = RESIN_MODULE_DIGEST_INITIAL;

  resin_ldr_cursor_init (&cursor, self->modules);
  while (resin_ldr_cursor_next (&cursor, &entry))
  {
    guint8 id[RESIN_STALKER_CACHE_UNIT_ID_SIZE];
    ResinStalkerCacheModule module;
    ResinStalkerCacheSegment whole;

    module.id = resin_identify_image (entry.dll_base, id) ? id : NULL;
    module.base = RESIN_ADDRESS (entry.dll_base);
    module.size = entry.size_of_image;
    whole.offset = 0;
    whole.size = module.size;
    module.segments = &whole;
    module.n_segments = 1;

    func (&module, user_data);

    count++;
    digest = resin_mix_module_digest (digest, cursor.current, &entry);
  }
  if (cursor.torn)
    return FALSE;

  if (!resin_stalker_cache_module_tracker_measure (self, &count_after,
        &digest_after) ||
      count_after != count ||
      digest_after != digest)
  {
    return FALSE;
  }

  self->seen_notification_count = notification_count;
  self->module_count = count;
  self->module_digest = digest;

  return TRUE;
}

static gboolean
resin_stalker_cache_module_tracker_measure (ResinStalkerCacheModuleTracker * self,
                                          guint * count,
                                          guint64 * digest)
{
  ResinLdrCursor cursor;
  ResinLdrDataTableEntry entry;

  *count = 0;
  *digest = RESIN_MODULE_DIGEST_INITIAL;

  resin_ldr_cursor_init (&cursor, self->modules);
  while (resin_ldr_cursor_next (&cursor, &entry))
  {
    (*count)++;
    *digest = resin_mix_module_digest (*digest, cursor.current, &entry);
  }

  return !cursor.torn;
}

static void
resin_ldr_cursor_init (ResinLdrCursor * self,
                     const LIST_ENTRY * head)
{
  self->head = head;
  self->current = head;
  self->next = ((const volatile LIST_ENTRY *) head)->Flink;
  self->torn = FALSE;
}

static gboolean
resin_ldr_cursor_next (ResinLdrCursor * self,
                     ResinLdrDataTableEntry * entry)
{
  if (self->next == self->head)
    return FALSE;

  if (!_resin_memory_read_page_into (self->next, sizeof (ResinLdrDataTableEntry),
        (guint8 *) entry) ||
      entry->in_load_order_links.Blink != self->current)
  {
    self->torn = TRUE;
    return FALSE;
  }

  self->current = self->next;
  self->next = entry->in_load_order_links.Flink;

  return TRUE;
}

static guint64
resin_mix_module_digest (guint64 digest,
                       const LIST_ENTRY * link,
                       const ResinLdrDataTableEntry * entry)
{
  digest = (digest ^ RESIN_ADDRESS (link)) * RESIN_MODULE_DIGEST_PRIME;
  digest = (digest ^ RESIN_ADDRESS (entry->dll_base)) * RESIN_MODULE_DIGEST_PRIME;
  digest = (digest ^ entry->size_of_image) * RESIN_MODULE_DIGEST_PRIME;

  return digest;
}

static gboolean
resin_identify_image (gconstpointer base,
                    guint8 * id)
{
  IMAGE_DOS_HEADER dos;
  IMAGE_NT_HEADERS nt;

  if (!_resin_memory_read_page_into (base, sizeof (dos), (guint8 *) &dos) ||
      dos.e_magic != IMAGE_DOS_SIGNATURE ||
      !_resin_memory_read_page_into ((const guint8 *) base + dos.e_lfanew,
        sizeof (nt), (guint8 *) &nt) ||
      nt.Signature != IMAGE_NT_SIGNATURE ||
      nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC)
  {
    return FALSE;
  }

  return resin_read_codeview_identity (base, &nt, id);
}

static gboolean
resin_read_codeview_identity (gconstpointer base,
                            const IMAGE_NT_HEADERS * nt,
                            guint8 * id)
{
  const IMAGE_DATA_DIRECTORY * directory;
  IMAGE_DEBUG_DIRECTORY entries[RESIN_MAX_DEBUG_DIRECTORIES];
  guint n, i;

  if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_DEBUG)
    return FALSE;

  directory = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
  n = MIN (directory->Size / sizeof (IMAGE_DEBUG_DIRECTORY),
      G_N_ELEMENTS (entries));
  if (n == 0 ||
      !_resin_memory_read_page_into (
        (const guint8 *) base + directory->VirtualAddress,
        n * sizeof (IMAGE_DEBUG_DIRECTORY), (guint8 *) entries))
  {
    return FALSE;
  }

  for (i = 0; i != n; i++)
  {
    const IMAGE_DEBUG_DIRECTORY * entry = &entries[i];
    ResinCodeViewInfo info;
    ResinCodeViewIdentity identity;

    if (entry->Type != IMAGE_DEBUG_TYPE_CODEVIEW ||
        entry->AddressOfRawData == 0 ||
        entry->SizeOfData < sizeof (info))
    {
      continue;
    }

    if (!_resin_memory_read_page_into (
          (const guint8 *) base + entry->AddressOfRawData, sizeof (info),
          (guint8 *) &info) ||
        info.signature != RESIN_CODEVIEW_PDB70_SIGNATURE)
    {
      continue;
    }

    identity.tag = RESIN_CODEVIEW_IDENTITY_TAG;
    memcpy (identity.guid, info.guid, sizeof (identity.guid));
    identity.age = info.age;

    _resin_stalker_cache_hash_identity (&identity, sizeof (identity), id);

    return TRUE;
  }

  return FALSE;
}

gboolean
_resin_stalker_cache_module_tracker_identify_module (
    ResinStalkerCacheModuleTracker * self,
    ResinAddress base,
    guint8 * id)
{
  return resin_identify_mapped_module (base, id);
}

static gboolean
resin_identify_mapped_module (ResinAddress base,
                            guint8 * id)
{
  WCHAR path[RESIN_GLOBALROOT_PREFIX_LENGTH + RESIN_MAPPED_FILE_NAME_CAPACITY];
  DWORD length;
  HANDLE file;
  BY_HANDLE_FILE_INFORMATION info;
  gboolean found;
  ResinFileIdentity identity;

  memcpy (path, RESIN_GLOBALROOT_PREFIX,
      RESIN_GLOBALROOT_PREFIX_LENGTH * sizeof (WCHAR));
  length = GetMappedFileNameW (GetCurrentProcess (), GSIZE_TO_POINTER (base),
      path + RESIN_GLOBALROOT_PREFIX_LENGTH, RESIN_MAPPED_FILE_NAME_CAPACITY);
  if (length == 0 || length == RESIN_MAPPED_FILE_NAME_CAPACITY)
    return FALSE;

  file = CreateFileW (path, FILE_READ_ATTRIBUTES,
      RESIN_STALKER_CACHE_FS_SHARE_ALL, NULL, OPEN_EXISTING, 0, NULL);
  if (file == INVALID_HANDLE_VALUE)
    return FALSE;
  found = GetFileInformationByHandle (file, &info);
  CloseHandle (file);
  if (!found)
    return FALSE;

  identity.tag = RESIN_FILE_IDENTITY_TAG;
  identity.volume_serial_number = info.dwVolumeSerialNumber;
  identity.file_index =
      ((guint64) info.nFileIndexHigh << 32) | info.nFileIndexLow;
  identity.size = ((guint64) info.nFileSizeHigh << 32) | info.nFileSizeLow;
  identity.creation_time =
      ((guint64) info.ftCreationTime.dwHighDateTime << 32) |
      info.ftCreationTime.dwLowDateTime;
  identity.last_write_time =
      ((guint64) info.ftLastWriteTime.dwHighDateTime << 32) |
      info.ftLastWriteTime.dwLowDateTime;

  _resin_stalker_cache_hash_identity (&identity, sizeof (identity), id);

  return TRUE;
}

gboolean
_resin_stalker_cache_describe_own_module (ResinFoundStalkerCacheModuleFunc func,
                                        gpointer user_data)
{
  const IMAGE_NT_HEADERS * nt;
  guint8 id[RESIN_STALKER_CACHE_UNIT_ID_SIZE];
  ResinStalkerCacheModule module;
  ResinStalkerCacheSegment whole;

  nt = (const IMAGE_NT_HEADERS *)
      ((const guint8 *) &__ImageBase + __ImageBase.e_lfanew);

  module.id = id;
  module.base = RESIN_ADDRESS (&__ImageBase);
  module.size = nt->OptionalHeader.SizeOfImage;
  whole.offset = 0;
  whole.size = module.size;
  module.segments = &whole;
  module.n_segments = 1;

  if (!resin_identify_image (&__ImageBase, id) &&
      !resin_identify_mapped_module (module.base, id))
  {
    return FALSE;
  }

  func (&module, user_data);

  return TRUE;
}

void
_resin_stalker_cache_query_target (ResinStalkerCacheTarget * target)
{
  ResinRtlGetVersionFunc rtl_get_version;
  RTL_OSVERSIONINFOW info = { 0, };

  rtl_get_version = (ResinRtlGetVersionFunc) GetProcAddress (
      GetModuleHandleW (L"ntdll.dll"), "RtlGetVersion");

  info.dwOSVersionInfoSize = sizeof (info);
  rtl_get_version (&info);

  target->os = resin_process_get_native_os ();
  target->os_version = (info.dwMajorVersion << 24) |
      ((info.dwMinorVersion & 0xff) << 16) |
      (info.dwBuildNumber & 0xffff);
  target->page_size = resin_query_page_size ();
}

gboolean
_resin_stalker_cache_fs_check_support (GError ** error)
{
  return TRUE;
}

ResinStalkerCacheFsHandle
_resin_stalker_cache_fs_open (const gchar * path,
                            ResinStalkerCacheFsMode mode)
{
  WCHAR wide_path[RESIN_STALKER_CACHE_FS_UTF16_PATH_MAX];
  DWORD access, disposition;

  if (!resin_widen_path (path, wide_path))
    return RESIN_STALKER_CACHE_FS_INVALID_HANDLE;

  switch (mode)
  {
    case RESIN_STALKER_CACHE_FS_READ:
      access = GENERIC_READ;
      disposition = OPEN_EXISTING;
      break;
    case RESIN_STALKER_CACHE_FS_EXECUTE:
      access = GENERIC_READ | GENERIC_EXECUTE;
      disposition = OPEN_EXISTING;
      break;
    case RESIN_STALKER_CACHE_FS_UPDATE:
      access = GENERIC_READ | GENERIC_WRITE;
      disposition = OPEN_ALWAYS;
      break;
    case RESIN_STALKER_CACHE_FS_REPLACE:
    default:
      if (!resin_delete_file (wide_path))
        return RESIN_STALKER_CACHE_FS_INVALID_HANDLE;
      access = GENERIC_WRITE;
      disposition = CREATE_NEW;
      break;
  }

  return CreateFileW (wide_path, access, RESIN_STALKER_CACHE_FS_SHARE_ALL, NULL,
      disposition, FILE_ATTRIBUTE_NORMAL, NULL);
}

static gboolean
resin_widen_path (const gchar * path,
                WCHAR * wide_path)
{
  return MultiByteToWideChar (CP_UTF8, 0, path, -1, wide_path,
      RESIN_STALKER_CACHE_FS_UTF16_PATH_MAX) != 0;
}

static gboolean
resin_delete_file (const WCHAR * path)
{
  if (DeleteFileW (path))
    return TRUE;

  switch (GetLastError ())
  {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
      return TRUE;
    case ERROR_ACCESS_DENIED:
      return resin_file_is_delete_pending (path);
    default:
      return FALSE;
  }
}

static gboolean
resin_file_is_delete_pending (const WCHAR * path)
{
  return GetFileAttributesW (path) == INVALID_FILE_ATTRIBUTES &&
      GetLastError () == ERROR_ACCESS_DENIED;
}

void
_resin_stalker_cache_fs_close (ResinStalkerCacheFsHandle handle)
{
  CloseHandle (handle);
}

void
_resin_stalker_cache_fs_lock (ResinStalkerCacheFsHandle handle)
{
  OVERLAPPED overlapped;

  resin_overlapped_init (&overlapped, RESIN_STALKER_CACHE_FS_LOCK_OFFSET);
  LockFileEx (handle, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &overlapped);
}

static void
resin_overlapped_init (OVERLAPPED * overlapped,
                     guint64 offset)
{
  memset (overlapped, 0, sizeof (OVERLAPPED));
  overlapped->Offset = (DWORD) offset;
  overlapped->OffsetHigh = (DWORD) (offset >> 32);
}

void
_resin_stalker_cache_fs_unlock (ResinStalkerCacheFsHandle handle)
{
  OVERLAPPED overlapped;

  resin_overlapped_init (&overlapped, RESIN_STALKER_CACHE_FS_LOCK_OFFSET);
  UnlockFileEx (handle, 0, 1, 0, &overlapped);
}

gboolean
_resin_stalker_cache_fs_read (ResinStalkerCacheFsHandle handle,
                            gpointer buffer,
                            gsize size,
                            guint64 offset)
{
  OVERLAPPED overlapped;
  DWORD n;

  resin_overlapped_init (&overlapped, offset);

  return ReadFile (handle, buffer, (DWORD) size, &n, &overlapped) &&
      n == size;
}

gboolean
_resin_stalker_cache_fs_write (ResinStalkerCacheFsHandle handle,
                             gconstpointer buffer,
                             gsize size,
                             guint64 offset)
{
  OVERLAPPED overlapped;
  DWORD n;

  resin_overlapped_init (&overlapped, offset);

  return WriteFile (handle, buffer, (DWORD) size, &n, &overlapped) &&
      n == size;
}

gboolean
_resin_stalker_cache_fs_query_size (ResinStalkerCacheFsHandle handle,
                                  guint64 * size)
{
  LARGE_INTEGER file_size;

  if (!GetFileSizeEx (handle, &file_size))
    return FALSE;

  *size = file_size.QuadPart;

  return TRUE;
}

gpointer
_resin_stalker_cache_fs_map (ResinStalkerCacheFsHandle handle,
                           gsize size)
{
  HANDLE mapping;
  gpointer data;

  mapping = CreateFileMappingW (handle, NULL, PAGE_READONLY,
      (DWORD) ((guint64) size >> 32), (DWORD) size, NULL);
  if (mapping == NULL)
    return NULL;

  data = MapViewOfFile (mapping, FILE_MAP_READ, 0, 0, size);

  CloseHandle (mapping);

  return data;
}

void
_resin_stalker_cache_fs_unmap (gpointer data,
                             gsize size)
{
  UnmapViewOfFile (data);
}

gpointer
_resin_stalker_cache_fs_map_private (ResinStalkerCacheFsHandle handle,
                                   guint64 offset,
                                   gsize size,
                                   gpointer address,
                                   ResinStalkerCacheView * view)
{
  SYSTEM_INFO info;
  guint64 view_offset;
  gsize view_size;
  HANDLE mapping;
  guint8 * base, * data;
  DWORD old_protection;

  GetSystemInfo (&info);
  view_offset = offset - (offset % info.dwAllocationGranularity);
  view_size = (gsize) (offset - view_offset) + size;

  mapping = CreateFileMappingW (handle, NULL, PAGE_EXECUTE_WRITECOPY, 0, 0,
      NULL);
  if (mapping == NULL)
    return NULL;

  base = MapViewOfFileEx (mapping, FILE_MAP_COPY | FILE_MAP_EXECUTE,
      (DWORD) (view_offset >> 32), (DWORD) view_offset, view_size,
      resin_find_free_area_near (address, view_size, &info));
  if (base == NULL)
  {
    base = MapViewOfFile (mapping, FILE_MAP_COPY | FILE_MAP_EXECUTE,
        (DWORD) (view_offset >> 32), (DWORD) view_offset, view_size);
  }

  CloseHandle (mapping);

  if (base == NULL)
    return NULL;

  data = base + (offset - view_offset);
  if (!VirtualProtect (base, view_size, PAGE_READONLY, &old_protection))
  {
    UnmapViewOfFile (base);
    return NULL;
  }

  view->base = base;
  view->size = view_size;

  return data;
}

static gpointer
resin_find_free_area_near (gpointer address,
                         gsize size,
                         const SYSTEM_INFO * info)
{
  const gsize hint = GPOINTER_TO_SIZE (address);
  const gsize granularity = info->dwAllocationGranularity;
  gsize lowest, highest, best, best_distance, cursor;
  MEMORY_BASIC_INFORMATION mbi;

  lowest = MAX (GPOINTER_TO_SIZE (info->lpMinimumApplicationAddress),
      (hint > RESIN_NEAR_VIEW_MAX_DISTANCE)
        ? hint - RESIN_NEAR_VIEW_MAX_DISTANCE
        : 0);
  highest = MIN (GPOINTER_TO_SIZE (info->lpMaximumApplicationAddress),
      hint + RESIN_NEAR_VIEW_MAX_DISTANCE);

  best = 0;
  best_distance = G_MAXSIZE;
  for (cursor = lowest;
      cursor < highest &&
      VirtualQuery (GSIZE_TO_POINTER (cursor), &mbi, sizeof (mbi)) != 0;
      cursor = GPOINTER_TO_SIZE (mbi.BaseAddress) + mbi.RegionSize)
  {
    const gsize first =
        RESIN_ALIGN_SIZE (GPOINTER_TO_SIZE (mbi.BaseAddress), granularity);
    const gsize end = GPOINTER_TO_SIZE (mbi.BaseAddress) + mbi.RegionSize;
    gsize candidate, distance;

    if (mbi.State != MEM_FREE || first > end || end - first < size)
      continue;

    candidate = CLAMP (hint & ~(granularity - 1), first,
        (end - size) & ~(granularity - 1));
    distance = (candidate > hint) ? candidate - hint : hint - candidate;
    if (distance < best_distance)
    {
      best = candidate;
      best_distance = distance;
    }
  }

  return GSIZE_TO_POINTER (best);
}

gboolean
_resin_stalker_cache_fs_protect (gpointer address,
                               gsize size,
                               ResinStalkerCacheFsAccess access)
{
  DWORD old_protection;

  return VirtualProtect (address, size, (access == RESIN_STALKER_CACHE_FS_CODE)
      ? PAGE_EXECUTE_READ
      : PAGE_WRITECOPY, &old_protection);
}

void
_resin_stalker_cache_fs_patch_code (gpointer page,
                                  gsize page_size,
                                  const ResinStalkerCacheCodePatch * patches,
                                  guint n_patches)
{
  DWORD old_protection;
  guint i;

  VirtualProtect (page, page_size, PAGE_EXECUTE_WRITECOPY, &old_protection);
  for (i = 0; i != n_patches; i++)
  {
    InterlockedExchange ((volatile LONG *) patches[i].location,
        (LONG) patches[i].value);
  }
  VirtualProtect (page, page_size, PAGE_EXECUTE_READ, &old_protection);
  FlushInstructionCache (GetCurrentProcess (), page, page_size);
}

gboolean
_resin_stalker_cache_fs_sync (ResinStalkerCacheFsHandle handle)
{
  return FlushFileBuffers (handle);
}

gboolean
_resin_stalker_cache_fs_remove (const gchar * path)
{
  WCHAR wide_path[RESIN_STALKER_CACHE_FS_UTF16_PATH_MAX];

  if (!resin_widen_path (path, wide_path))
    return FALSE;

  return resin_delete_file (wide_path);
}
