/*
 * Copyright (C) 2020-2021 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinquickdatabase.h"

#include "resinquickinterceptor.h"
#include "resinquickmacros.h"

typedef struct _ResinDatabase ResinDatabase;
typedef guint ResinStorage;

struct _ResinDatabase
{
  sqlite3 * handle;
  gchar * path;
  ResinStorage storage;
  ResinQuickDatabase * parent;
};

enum _ResinStorage
{
  RESIN_STORAGE_FILESYSTEM,
  RESIN_STORAGE_MEMORY
};

RESINJS_DECLARE_FUNCTION (resinjs_database_open)
RESINJS_DECLARE_FUNCTION (resinjs_database_open_inline)

static gboolean resin_database_get_unchecked (JSContext * ctx, JSValueConst val,
    ResinQuickCore * core, ResinDatabase ** database);
RESINJS_DECLARE_CONSTRUCTOR (resinjs_database_construct)
RESINJS_DECLARE_FINALIZER (resinjs_database_finalize)
RESINJS_DECLARE_FUNCTION (resinjs_database_close)
RESINJS_DECLARE_FUNCTION (resinjs_database_exec)
RESINJS_DECLARE_FUNCTION (resinjs_database_prepare)
RESINJS_DECLARE_FUNCTION (resinjs_database_dump)

static JSValue resin_database_new (JSContext * ctx, sqlite3 * handle,
    const gchar * path, ResinStorage storage, ResinQuickDatabase * parent);
static void resin_database_free (ResinDatabase * self);
static void resin_database_close (ResinDatabase * self);

RESINJS_DECLARE_FINALIZER (resinjs_statement_finalize)
RESINJS_DECLARE_GETTER (resinjs_statement_get_column_names)
RESINJS_DECLARE_GETTER (resinjs_statement_get_column_types)
RESINJS_DECLARE_GETTER (resinjs_statement_get_declared_types)
RESINJS_DECLARE_GETTER (resinjs_statement_get_params_count)
RESINJS_DECLARE_FUNCTION (resinjs_statement_bind_integer)
RESINJS_DECLARE_FUNCTION (resinjs_statement_bind_float)
RESINJS_DECLARE_FUNCTION (resinjs_statement_bind_text)
RESINJS_DECLARE_FUNCTION (resinjs_statement_bind_blob)
RESINJS_DECLARE_FUNCTION (resinjs_statement_bind_null)
RESINJS_DECLARE_FUNCTION (resinjs_statement_step)
RESINJS_DECLARE_FUNCTION (resinjs_statement_reset)

static JSValue resin_statement_new (JSContext * ctx, sqlite3_stmt * handle,
    ResinQuickDatabase * parent);

static JSValue resin_parse_row (JSContext * ctx, sqlite3_stmt * statement);
static JSValue resin_parse_column (JSContext * ctx, sqlite3_stmt * statement,
    guint index);
static const char * resin_column_type_to_string (int type);

static const JSClassDef resinjs_database_def =
{
  .class_name = "SqliteDatabase",
  .finalizer = resinjs_database_finalize,
};

static const JSCFunctionListEntry resinjs_database_module_entries[] =
{
  JS_CFUNC_DEF ("_open", 0, resinjs_database_open),
  JS_CFUNC_DEF ("openInline", 0, resinjs_database_open_inline),
};

static const JSCFunctionListEntry resinjs_database_entries[] =
{
  JS_CFUNC_DEF ("close", 0, resinjs_database_close),
  JS_CFUNC_DEF ("exec", 0, resinjs_database_exec),
  JS_CFUNC_DEF ("prepare", 0, resinjs_database_prepare),
  JS_CFUNC_DEF ("dump", 0, resinjs_database_dump),
};

static const JSClassDef resinjs_statement_def =
{
  .class_name = "SqliteStatement",
  .finalizer = resinjs_statement_finalize,
};

static const JSCFunctionListEntry resinjs_statement_entries[] =
{
  JS_CGETSET_DEF ("columnNames", resinjs_statement_get_column_names, NULL),
  JS_CGETSET_DEF ("columnTypes", resinjs_statement_get_column_types, NULL),
  JS_CGETSET_DEF ("declaredTypes", resinjs_statement_get_declared_types, NULL),
  JS_CGETSET_DEF ("paramsCount", resinjs_statement_get_params_count, NULL),
  JS_CFUNC_DEF ("bindInteger", 0, resinjs_statement_bind_integer),
  JS_CFUNC_DEF ("bindFloat", 0, resinjs_statement_bind_float),
  JS_CFUNC_DEF ("bindText", 0, resinjs_statement_bind_text),
  JS_CFUNC_DEF ("bindBlob", 0, resinjs_statement_bind_blob),
  JS_CFUNC_DEF ("bindNull", 0, resinjs_statement_bind_null),
  JS_CFUNC_DEF ("step", 0, resinjs_statement_step),
  JS_CFUNC_DEF ("reset", 0, resinjs_statement_reset),
};

void
_resin_quick_database_init (ResinQuickDatabase * self,
                          JSValue ns,
                          ResinQuickCore * core)
{
  JSContext * ctx = core->ctx;
  JSValue proto, ctor;

  self->core = core;

  _resin_quick_core_store_module_data (core, "database", self);

  _resin_quick_create_class (ctx, &resinjs_database_def, core,
      &self->database_class, &proto);
  ctor = JS_NewCFunction2 (ctx, resinjs_database_construct,
      resinjs_database_def.class_name, 0, JS_CFUNC_constructor, 0);
  JS_SetConstructor (ctx, ctor, proto);
  JS_SetPropertyFunctionList (ctx, ctor, resinjs_database_module_entries,
      G_N_ELEMENTS (resinjs_database_module_entries));
  JS_SetPropertyFunctionList (ctx, proto, resinjs_database_entries,
      G_N_ELEMENTS (resinjs_database_entries));
  JS_DefinePropertyValueStr (ctx, ns, resinjs_database_def.class_name, ctor,
      JS_PROP_C_W_E);

  _resin_quick_create_class (ctx, &resinjs_statement_def, core,
      &self->statement_class, &proto);
  JS_SetPropertyFunctionList (ctx, proto, resinjs_statement_entries,
      G_N_ELEMENTS (resinjs_statement_entries));

  self->memory_vfs = resin_memory_vfs_new ();
  sqlite3_vfs_register (&self->memory_vfs->vfs, FALSE);
}

void
_resin_quick_database_dispose (ResinQuickDatabase * self)
{
}

void
_resin_quick_database_finalize (ResinQuickDatabase * self)
{
  sqlite3_vfs_unregister (&self->memory_vfs->vfs);
  resin_memory_vfs_free (self->memory_vfs);
}

static ResinQuickDatabase *
resinjs_get_parent_module (ResinQuickCore * core)
{
  return _resin_quick_core_load_module_data (core, "database");
}

RESINJS_DEFINE_FUNCTION (resinjs_database_open)
{
  ResinQuickDatabase * self;
  const gchar * path;
  gint flags;
  sqlite3 * handle;
  gint status;

  self = resinjs_get_parent_module (core);

  if (!_resin_quick_args_parse (args, "si", &path, &flags))
    return JS_EXCEPTION;

  handle = NULL;

  RESINJS_INTERCEPTOR_IGNORE ();

  status = sqlite3_open_v2 (path, &handle, flags, NULL);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  if (status != SQLITE_OK)
    goto invalid_database;

  return resin_database_new (ctx, handle, path, RESIN_STORAGE_FILESYSTEM, self);

invalid_database:
  {
    RESINJS_INTERCEPTOR_IGNORE ();

    sqlite3_close_v2 (handle);

    RESINJS_INTERCEPTOR_UNIGNORE ();

    return _resin_quick_throw_literal (ctx, sqlite3_errstr (status));
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_database_open_inline)
{
  ResinQuickDatabase * self;
  const gchar * encoded_contents;
  gpointer contents;
  gsize size;
  gboolean valid;
  const gchar * path;
  sqlite3 * handle;
  gint status;

  self = resinjs_get_parent_module (core);

  if (!_resin_quick_args_parse (args, "s", &encoded_contents))
    return JS_EXCEPTION;

  valid =
      resin_memory_vfs_contents_from_string (encoded_contents, &contents, &size);
  if (!valid)
    goto invalid_data;

  path = resin_memory_vfs_add_file (self->memory_vfs, contents, size);

  handle = NULL;

  RESINJS_INTERCEPTOR_IGNORE ();

  status = sqlite3_open_v2 (path, &handle, SQLITE_OPEN_READWRITE,
      self->memory_vfs->name);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  if (status != SQLITE_OK)
    goto invalid_database;

  return resin_database_new (ctx, handle, path, RESIN_STORAGE_MEMORY, self);

invalid_data:
  {
    return _resin_quick_throw_literal (ctx, "invalid data");
  }
invalid_database:
  {
    RESINJS_INTERCEPTOR_IGNORE ();

    sqlite3_close_v2 (handle);

    RESINJS_INTERCEPTOR_UNIGNORE ();

    resin_memory_vfs_remove_file (self->memory_vfs, path);

    return _resin_quick_throw_literal (ctx, sqlite3_errstr (status));
  }
}

static gboolean
resin_database_get (JSContext * ctx,
                  JSValueConst val,
                  ResinQuickCore * core,
                  ResinDatabase ** database)
{
  ResinDatabase * db;

  if (!resin_database_get_unchecked (ctx, val, core, &db))
    return FALSE;

  if (db->handle == NULL)
  {
    _resin_quick_throw_literal (ctx, "database is closed");
    return FALSE;
  }

  *database = db;
  return TRUE;
}

static gboolean
resin_database_get_unchecked (JSContext * ctx,
                            JSValueConst val,
                            ResinQuickCore * core,
                            ResinDatabase ** database)
{
  return _resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->database_class, core,
      (gpointer *) database);
}

RESINJS_DEFINE_CONSTRUCTOR (resinjs_database_construct)
{
  return _resin_quick_throw_literal (ctx, "not user-instantiable");
}

RESINJS_DEFINE_FINALIZER (resinjs_database_finalize)
{
  ResinDatabase * db;

  db = JS_GetOpaque (val, resinjs_get_parent_module (core)->database_class);
  if (db == NULL)
    return;

  RESINJS_INTERCEPTOR_IGNORE ();

  resin_database_free (db);

  RESINJS_INTERCEPTOR_UNIGNORE ();
}

RESINJS_DEFINE_FUNCTION (resinjs_database_close)
{
  ResinDatabase * self;

  if (!resin_database_get_unchecked (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  RESINJS_INTERCEPTOR_IGNORE ();

  resin_database_close (self);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_database_exec)
{
  ResinDatabase * self;
  const gchar * sql;
  gchar * error_message;
  gint status;

  if (!resin_database_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "s", &sql))
    return JS_EXCEPTION;

  RESINJS_INTERCEPTOR_IGNORE ();

  status = sqlite3_exec (self->handle, sql, NULL, NULL, &error_message);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  if (status != SQLITE_OK)
    goto error;

  return JS_UNDEFINED;

error:
  {
    _resin_quick_throw_literal (ctx, error_message);

    RESINJS_INTERCEPTOR_IGNORE ();

    sqlite3_free (error_message);

    RESINJS_INTERCEPTOR_UNIGNORE ();

    return JS_EXCEPTION;
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_database_prepare)
{
  ResinDatabase * self;
  const gchar * sql;
  sqlite3_stmt * statement;
  gint status;

  if (!resin_database_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "s", &sql))
    return JS_EXCEPTION;

  statement = NULL;

  RESINJS_INTERCEPTOR_IGNORE ();

  status = sqlite3_prepare_v2 (self->handle, sql, -1, &statement, NULL);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  if (statement == NULL)
    goto invalid_sql;

  return resin_statement_new (ctx, statement, resinjs_get_parent_module (core));

invalid_sql:
  {
    if (status == SQLITE_OK)
      _resin_quick_throw_literal (ctx, "invalid statement");
    else
      _resin_quick_throw_literal (ctx, sqlite3_errstr (status));
    return JS_EXCEPTION;
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_database_dump)
{
  JSValue result;
  ResinDatabase * self;
  gpointer data, malloc_data;
  gsize size;
  GError * error;
  gchar * data_str;

  if (!resin_database_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (self->storage == RESIN_STORAGE_MEMORY)
  {
    resin_memory_vfs_get_file_contents (self->parent->memory_vfs, self->path,
        &data, &size);

    malloc_data = NULL;
  }
  else
  {
    error = NULL;
    if (!g_file_get_contents (self->path, (gchar **) &data, &size, &error))
      return _resin_quick_throw_error (ctx, &error);

    malloc_data = data;
  }

  data_str = resin_memory_vfs_contents_to_string (data, size);

  result = JS_NewString (ctx, data_str);

  g_free (data_str);
  g_free (malloc_data);

  return result;
}

static JSValue
resin_database_new (JSContext * ctx,
                  sqlite3 * handle,
                  const gchar * path,
                  ResinStorage storage,
                  ResinQuickDatabase * parent)
{
  JSValue wrapper;
  ResinDatabase * db;

  wrapper = JS_NewObjectClass (ctx, parent->database_class);

  db = g_slice_new (ResinDatabase);
  db->handle = handle;
  db->path = g_strdup (path);
  db->storage = storage;
  db->parent = parent;

  JS_SetOpaque (wrapper, db);

  return wrapper;
}

static void
resin_database_free (ResinDatabase * self)
{
  resin_database_close (self);

  g_free (self->path);

  g_slice_free (ResinDatabase, self);
}

static void
resin_database_close (ResinDatabase * self)
{
  if (self->handle == NULL)
    return;

  sqlite3_close_v2 (self->handle);
  self->handle = NULL;

  if (self->storage == RESIN_STORAGE_MEMORY)
    resin_memory_vfs_remove_file (self->parent->memory_vfs, self->path);
}

static gboolean
resin_statement_get (JSContext * ctx,
                   JSValueConst val,
                   ResinQuickCore * core,
                   sqlite3_stmt ** statement)
{
  return _resin_quick_unwrap (ctx, val,
      resinjs_get_parent_module (core)->statement_class, core,
      (gpointer *) statement);
}

RESINJS_DEFINE_FINALIZER (resinjs_statement_finalize)
{
  sqlite3_stmt * s;

  s = JS_GetOpaque (val, resinjs_get_parent_module (core)->statement_class);
  if (s == NULL)
    return;

  RESINJS_INTERCEPTOR_IGNORE ();

  sqlite3_finalize (s);

  RESINJS_INTERCEPTOR_UNIGNORE ();
}

RESINJS_DEFINE_GETTER (resinjs_statement_get_column_names)
{
  sqlite3_stmt * self;
  JSValue result;
  gint num_columns, i;

  if (!resin_statement_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  num_columns = sqlite3_column_count (self);

  result = JS_NewArray (ctx);

  for (i = 0; i != num_columns; i++)
  {
    JS_DefinePropertyValueUint32 (ctx, result, i,
        JS_NewString (ctx, sqlite3_column_name (self, i)),
        JS_PROP_C_W_E);
  }

  return result;
}

RESINJS_DEFINE_GETTER (resinjs_statement_get_column_types)
{
  sqlite3_stmt * self;
  JSValue result;
  gint num_columns, i;

  if (!resin_statement_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  num_columns = sqlite3_column_count (self);

  result = JS_NewArray (ctx);

  for (i = 0; i != num_columns; i++)
  {
    JS_DefinePropertyValueUint32 (ctx, result, i,
        JS_NewString (ctx,
            resin_column_type_to_string (sqlite3_column_type (self, i))),
        JS_PROP_C_W_E);
  }

  return result;
}

RESINJS_DEFINE_GETTER (resinjs_statement_get_declared_types)
{
  sqlite3_stmt * self;
  JSValue result;
  gint num_columns, i;

  if (!resin_statement_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  num_columns = sqlite3_column_count (self);

  result = JS_NewArray (ctx);

  for (i = 0; i != num_columns; i++)
  {
    const char * decl_type = sqlite3_column_decltype (self, i);
    JS_DefinePropertyValueUint32 (ctx, result, i,
        (decl_type != NULL) ? JS_NewString (ctx, decl_type) : JS_NULL,
        JS_PROP_C_W_E);
  }

  return result;
}

RESINJS_DEFINE_GETTER (resinjs_statement_get_params_count)
{
  sqlite3_stmt * self;

  if (!resin_statement_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  return JS_NewInt32 (ctx, sqlite3_bind_parameter_count (self));
}

RESINJS_DEFINE_FUNCTION (resinjs_statement_bind_integer)
{
  sqlite3_stmt * self;
  gint index;
  gint64 value;
  gint status;

  if (!resin_statement_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "iq", &index, &value))
    return JS_EXCEPTION;

  RESINJS_INTERCEPTOR_IGNORE ();

  status = sqlite3_bind_int64 (self, index, value);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  if (status != SQLITE_OK)
    return _resin_quick_throw_literal (ctx, sqlite3_errstr (status));

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_statement_bind_float)
{
  sqlite3_stmt * self;
  gint index;
  gdouble value;
  gint status;

  if (!resin_statement_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "in", &index, &value))
    return JS_EXCEPTION;

  RESINJS_INTERCEPTOR_IGNORE ();

  status = sqlite3_bind_double (self, index, value);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  if (status != SQLITE_OK)
    return _resin_quick_throw_literal (ctx, sqlite3_errstr (status));

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_statement_bind_text)
{
  sqlite3_stmt * self;
  gint index;
  const gchar * value;
  gint status;

  if (!resin_statement_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "is", &index, &value))
    return JS_EXCEPTION;

  RESINJS_INTERCEPTOR_IGNORE ();

  status = sqlite3_bind_text (self, index, value, -1, SQLITE_TRANSIENT);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  if (status != SQLITE_OK)
    return _resin_quick_throw_literal (ctx, sqlite3_errstr (status));

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_statement_bind_blob)
{
  sqlite3_stmt * self;
  gint index;
  GBytes * bytes;
  gpointer data;
  gsize size;
  gint status;

  if (!resin_statement_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "iB~", &index, &bytes))
    return JS_EXCEPTION;

  data = g_bytes_unref_to_data (_resin_quick_args_steal_bytes (args, bytes),
      &size);

  RESINJS_INTERCEPTOR_IGNORE ();

  status = sqlite3_bind_blob64 (self, index, data, size, g_free);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  if (status != SQLITE_OK)
    return _resin_quick_throw_literal (ctx, sqlite3_errstr (status));

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_statement_bind_null)
{
  sqlite3_stmt * self;
  gint index, status;

  if (!resin_statement_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  if (!_resin_quick_args_parse (args, "i", &index))
    return JS_EXCEPTION;

  RESINJS_INTERCEPTOR_IGNORE ();

  status = sqlite3_bind_null (self, index);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  if (status != SQLITE_OK)
    return _resin_quick_throw_literal (ctx, sqlite3_errstr (status));

  return JS_UNDEFINED;
}

RESINJS_DEFINE_FUNCTION (resinjs_statement_step)
{
  sqlite3_stmt * self;
  gint status;

  if (!resin_statement_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  RESINJS_INTERCEPTOR_IGNORE ();

  status = sqlite3_step (self);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  switch (status)
  {
    case SQLITE_ROW:
      return resin_parse_row (ctx, self);
    case SQLITE_DONE:
      return JS_NULL;
    default:
      return _resin_quick_throw_literal (ctx, sqlite3_errstr (status));
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_statement_reset)
{
  sqlite3_stmt * self;
  gint status;

  if (!resin_statement_get (ctx, this_val, core, &self))
    return JS_EXCEPTION;

  RESINJS_INTERCEPTOR_IGNORE ();

  status = sqlite3_reset (self);

  RESINJS_INTERCEPTOR_UNIGNORE ();

  if (status != SQLITE_OK)
    return _resin_quick_throw_literal (ctx, sqlite3_errstr (status));

  return JS_UNDEFINED;
}

static JSValue
resin_statement_new (JSContext * ctx,
                   sqlite3_stmt * handle,
                   ResinQuickDatabase * parent)
{
  JSValue wrapper = JS_NewObjectClass (ctx, parent->statement_class);

  JS_SetOpaque (wrapper, handle);

  return wrapper;
}

static JSValue
resin_parse_row (JSContext * ctx,
               sqlite3_stmt * statement)
{
  JSValue row;
  gint num_columns, i;

  row = JS_NewArray (ctx);

  num_columns = sqlite3_column_count (statement);

  for (i = 0; i != num_columns; i++)
  {
    JS_DefinePropertyValueUint32 (ctx, row, i,
        resin_parse_column (ctx, statement, i),
        JS_PROP_C_W_E);
  }

  return row;
}

static JSValue
resin_parse_column (JSContext * ctx,
                  sqlite3_stmt * statement,
                  guint index)
{
  switch (sqlite3_column_type (statement, index))
  {
    case SQLITE_INTEGER:
      return JS_NewInt64 (ctx, sqlite3_column_int64 (statement, index));
    case SQLITE_FLOAT:
      return JS_NewFloat64 (ctx, sqlite3_column_double (statement, index));
    case SQLITE_TEXT:
      return JS_NewString (ctx,
          (const char *) sqlite3_column_text (statement, index));
    case SQLITE_BLOB:
      return JS_NewArrayBufferCopy (ctx, sqlite3_column_blob (statement, index),
          sqlite3_column_bytes (statement, index));
    case SQLITE_NULL:
      return JS_NULL;
    default:
      g_assert_not_reached ();
  }
}

static const char *
resin_column_type_to_string (int type)
{
  switch (type)
  {
    case SQLITE_INTEGER: return "integer";
    case SQLITE_FLOAT:   return "float";
    case SQLITE_TEXT:    return "text";
    case SQLITE_BLOB:    return "blob";
    case SQLITE_NULL:    return "null";
    default:
      g_assert_not_reached ();
  }
}
