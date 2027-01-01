/*
 * Copyright (C) 2017-2024 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinv8database.h"

#include "resinv8macros.h"
#include "resinv8scope.h"

#define RESINJS_MODULE_NAME Database

using namespace v8;

struct ResinDatabase
{
  Global<Object> * wrapper;
  sqlite3 * handle;
  gchar * path;
  gboolean is_virtual;
  ResinV8Database * module;
};

struct ResinStatement
{
  Global<Object> * wrapper;
  sqlite3_stmt * handle;
  ResinV8Database * module;
};

RESINJS_DECLARE_FUNCTION (resinjs_database_open)
RESINJS_DECLARE_FUNCTION (resinjs_database_open_inline)

RESINJS_DECLARE_FUNCTION (resinjs_database_close)
RESINJS_DECLARE_FUNCTION (resinjs_database_exec)
RESINJS_DECLARE_FUNCTION (resinjs_database_prepare)
RESINJS_DECLARE_FUNCTION (resinjs_database_dump)

static Local<Object> resin_database_new (sqlite3 * handle, const gchar * path,
    gboolean is_virtual, ResinV8Database * module);
static void resin_database_free (ResinDatabase * self);
static void resin_database_close (ResinDatabase * self);
static gboolean resin_database_check_open (ResinDatabase * self, Isolate * isolate);
static void resin_database_on_weak_notify (
    const WeakCallbackInfo<ResinDatabase> & info);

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

static Local<Object> resin_statement_new (sqlite3_stmt * handle,
    ResinV8Database * module);
static void resin_statement_free (ResinStatement * self);
static void resin_statement_on_weak_notify (
    const WeakCallbackInfo<ResinStatement> & info);

static Local<Array> resin_parse_row (Isolate * isolate, sqlite3_stmt * statement);
static Local<Value> resin_parse_column (Isolate * isolate,
    sqlite3_stmt * statement, guint index);
static const char * resin_column_type_to_string (int type);

static const ResinV8Function resinjs_database_module_functions[] =
{
  { "_open", resinjs_database_open },
  { "openInline", resinjs_database_open_inline },

  { NULL, NULL }
};

static const ResinV8Function resinjs_database_functions[] =
{
  { "close", resinjs_database_close },
  { "exec", resinjs_database_exec },
  { "prepare", resinjs_database_prepare },
  { "dump", resinjs_database_dump },

  { NULL, NULL }
};

static const ResinV8Property resinjs_statement_values[] =
{
  { "columnNames", resinjs_statement_get_column_names, NULL },
  { "columnTypes", resinjs_statement_get_column_types, NULL },
  { "declaredTypes", resinjs_statement_get_declared_types, NULL },
  { "paramsCount", resinjs_statement_get_params_count, NULL },

  { NULL, NULL, NULL }
};

static const ResinV8Function resinjs_statement_functions[] =
{
  { "bindInteger", resinjs_statement_bind_integer },
  { "bindFloat", resinjs_statement_bind_float },
  { "bindText", resinjs_statement_bind_text },
  { "bindBlob", resinjs_statement_bind_blob },
  { "bindNull", resinjs_statement_bind_null },
  { "step", resinjs_statement_step },
  { "reset", resinjs_statement_reset },

  { NULL, NULL }
};

void
_resin_v8_database_init (ResinV8Database * self,
                       ResinV8Core * core,
                       Local<ObjectTemplate> scope)
{
  auto isolate = core->isolate;

  self->core = core;

  auto module = External::New (isolate, self, kExternalPointerTypeTagDefault);

  auto database = _resin_v8_create_class ("SqliteDatabase", nullptr, scope,
      module, isolate);
  _resin_v8_class_add_static (database, resinjs_database_module_functions, module,
      isolate);
  _resin_v8_class_add (database, resinjs_database_functions, module, isolate);
  self->database = new Global<FunctionTemplate> (isolate, database);

  auto statement = _resin_v8_create_class ("SqliteStatement", nullptr, scope,
      module, isolate);
  _resin_v8_class_add (statement, resinjs_statement_values, module, isolate);
  _resin_v8_class_add (statement, resinjs_statement_functions, module, isolate);
  self->statement = new Global<FunctionTemplate> (isolate, statement);

  self->memory_vfs = resin_memory_vfs_new ();
  sqlite3_vfs_register (&self->memory_vfs->vfs, FALSE);
}

void
_resin_v8_database_realize (ResinV8Database * self)
{
  self->databases = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_database_free);
  self->statements = g_hash_table_new_full (NULL, NULL, NULL,
      (GDestroyNotify) resin_statement_free);
}

void
_resin_v8_database_dispose (ResinV8Database * self)
{
  g_hash_table_unref (self->statements);
  self->statements = NULL;

  g_hash_table_unref (self->databases);
  self->databases = NULL;

  delete self->statement;
  self->statement = nullptr;

  delete self->database;
  self->database = nullptr;
}

void
_resin_v8_database_finalize (ResinV8Database * self)
{
  sqlite3_vfs_unregister (&self->memory_vfs->vfs);
  resin_memory_vfs_free (self->memory_vfs);
}

RESINJS_DEFINE_FUNCTION (resinjs_database_open)
{
  gchar * path;
  gint flags;
  sqlite3 * handle;
  gint status;
  Local<Object> object;

  if (!_resin_v8_args_parse (args, "si", &path, &flags))
    return;

  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  handle = NULL;
  status = sqlite3_open_v2 (path, &handle, flags, NULL);
  if (status != SQLITE_OK)
    goto invalid_database;

  object = resin_database_new (handle, path, FALSE, module);

  info.GetReturnValue ().Set (object);

  g_free (path);

  return;

invalid_database:
  {
    sqlite3_close_v2 (handle);
    g_free (path);
    _resin_v8_throw (isolate, "%s", sqlite3_errstr (status));
    return;
  }
}

RESINJS_DEFINE_FUNCTION (resinjs_database_open_inline)
{
  gchar * encoded_contents;
  gpointer contents;
  gsize size;
  gboolean valid;
  const gchar * path;
  sqlite3 * handle;
  gint status;
  Local<Object> object;

  if (!_resin_v8_args_parse (args, "s", &encoded_contents))
    return;

  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  valid =
      resin_memory_vfs_contents_from_string (encoded_contents, &contents, &size);
  g_free (encoded_contents);
  if (!valid)
    goto invalid_data;

  path = resin_memory_vfs_add_file (module->memory_vfs, contents, size);

  handle = NULL;
  status = sqlite3_open_v2 (path, &handle, SQLITE_OPEN_READWRITE,
      module->memory_vfs->name);
  if (status != SQLITE_OK)
    goto invalid_database;

  object = resin_database_new (handle, path, TRUE, module);

  info.GetReturnValue ().Set (object);

  return;

invalid_data:
  {
    _resin_v8_throw (isolate, "invalid data");
    return;
  }
invalid_database:
  {
    sqlite3_close_v2 (handle);
    resin_memory_vfs_remove_file (module->memory_vfs, path);
    _resin_v8_throw (isolate, "%s", sqlite3_errstr (status));
    return;
  }
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_database_close, ResinDatabase)
{
  resin_database_close (self);
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_database_exec, ResinDatabase)
{
  gchar * sql, * error_message;
  gint status;

  if (!resin_database_check_open (self, isolate))
    return;

  if (!_resin_v8_args_parse (args, "s", &sql))
    return;

  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  status = sqlite3_exec (self->handle, sql, NULL, NULL, &error_message);
  g_free (sql);
  if (status != SQLITE_OK)
    goto error;

  return;

error:
  {
    _resin_v8_throw (isolate, "%s", error_message);
    sqlite3_free (error_message);
    return;
  }
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_database_prepare, ResinDatabase)
{
  gchar * sql;
  sqlite3_stmt * statement;
  gint status;
  Local<Object> object;

  if (!resin_database_check_open (self, isolate))
    return;

  if (!_resin_v8_args_parse (args, "s", &sql))
    return;

  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  statement = NULL;
  status = sqlite3_prepare_v2 (self->handle, sql, -1, &statement, NULL);
  g_free (sql);
  if (statement == NULL)
    goto invalid_sql;

  object = resin_statement_new (statement, module);

  info.GetReturnValue ().Set (object);

  return;

invalid_sql:
  {
    if (status == SQLITE_OK)
      _resin_v8_throw (isolate, "invalid statement");
    else
      _resin_v8_throw (isolate, "%s", sqlite3_errstr (status));
    return;
  }
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_database_dump, ResinDatabase)
{
  gpointer data, malloc_data;
  gsize size;
  GError * error;
  gchar * data_str;

  if (!resin_database_check_open (self, isolate))
    return;

  if (self->is_virtual)
  {
    gboolean found;

    found = resin_memory_vfs_get_file_contents (module->memory_vfs, self->path,
        &data, &size);
    g_assert (found);

    malloc_data = NULL;
  }
  else
  {
    error = NULL;
    g_file_get_contents (self->path, (gchar **) &data, &size, &error);
    if (_resin_v8_maybe_throw (isolate, &error))
      return;

    malloc_data = data;
  }

  data_str = resin_memory_vfs_contents_to_string (data, size);

  info.GetReturnValue ().Set (_resin_v8_string_new_ascii (isolate, data_str));

  g_free (data_str);
  g_free (malloc_data);
}

static Local<Object>
resin_database_new (sqlite3 * handle,
                  const gchar * path,
                  gboolean is_virtual,
                  ResinV8Database * module)
{
  auto isolate = module->core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto constructor = Local<FunctionTemplate>::New (isolate,
      *module->database);
  auto object = constructor->GetFunction (context).ToLocalChecked ()
      ->NewInstance (context, 0, nullptr).ToLocalChecked ();

  auto database = g_slice_new (ResinDatabase);
  database->wrapper = new Global<Object> (isolate, object);
  database->wrapper->SetWeak (database, resin_database_on_weak_notify,
      WeakCallbackType::kParameter);
  database->handle = handle;
  database->path = g_strdup (path);
  database->is_virtual = is_virtual;
  database->module = module;

  object->SetAlignedPointerInInternalField (0, database,
      kEmbedderDataTypeTagDefault);

  g_hash_table_add (module->databases, database);

  return object;
}

static void
resin_database_free (ResinDatabase * self)
{
  resin_database_close (self);

  delete self->wrapper;

  g_slice_free (ResinDatabase, self);
}

static void
resin_database_close (ResinDatabase * self)
{
  if (self->handle == NULL)
    return;

  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  sqlite3_close_v2 (self->handle);
  self->handle = NULL;

  if (self->is_virtual)
    resin_memory_vfs_remove_file (self->module->memory_vfs, self->path);

  g_free (self->path);
  self->path = NULL;
}

static gboolean
resin_database_check_open (ResinDatabase * self,
                         Isolate * isolate)
{
  if (self->handle == NULL)
  {
    _resin_v8_throw (isolate, "database is closed");
    return FALSE;
  }

  return TRUE;
}

static void
resin_database_on_weak_notify (const WeakCallbackInfo<ResinDatabase> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();
  g_hash_table_remove (self->module->databases, self);
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_statement_get_column_names, ResinStatement)
{
  auto context = isolate->GetCurrentContext ();
  auto num_columns = sqlite3_column_count (self->handle);
  auto result = Array::New (isolate, num_columns);

  for (gint index = 0; index != num_columns; index++)
  {
    auto name = String::NewFromUtf8 (isolate,
        sqlite3_column_name (self->handle, index),
        NewStringType::kNormal).ToLocalChecked ();
    result->Set (context, index, name).Check ();
  }

  info.GetReturnValue ().Set (result);
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_statement_get_column_types, ResinStatement)
{
  auto context = isolate->GetCurrentContext ();
  auto num_columns = sqlite3_column_count (self->handle);
  auto result = Array::New (isolate, num_columns);

  for (gint index = 0; index != num_columns; index++)
  {
    auto type_name = String::NewFromUtf8 (isolate,
        resin_column_type_to_string (sqlite3_column_type (self->handle, index)),
        NewStringType::kNormal).ToLocalChecked ();
    result->Set (context, index, type_name).Check ();
  }

  info.GetReturnValue ().Set (result);
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_statement_get_declared_types, ResinStatement)
{
  auto context = isolate->GetCurrentContext ();
  auto num_columns = sqlite3_column_count (self->handle);
  auto result = Array::New (isolate, num_columns);

  for (gint index = 0; index != num_columns; index++)
  {
    auto decl_type = sqlite3_column_decltype (self->handle, index);
    Local<Value> value;
    if (decl_type != NULL)
    {
      value = String::NewFromUtf8 (isolate, decl_type,
          NewStringType::kNormal).ToLocalChecked ();
    }
    else
    {
      value = Null (isolate);
    }
    result->Set (context, index, value).Check ();
  }

  info.GetReturnValue ().Set (result);
}

RESINJS_DEFINE_CLASS_GETTER (resinjs_statement_get_params_count, ResinStatement)
{
  info.GetReturnValue ().Set (
      sqlite3_bind_parameter_count (self->handle));
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_statement_bind_integer, ResinStatement)
{
  gint index;
  gint64 value;
  if (!_resin_v8_args_parse (args, "iq", &index, &value))
    return;

  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  auto status = sqlite3_bind_int64 (self->handle, index, value);
  if (status != SQLITE_OK)
    _resin_v8_throw (isolate, "%s", sqlite3_errstr (status));
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_statement_bind_float, ResinStatement)
{
  gint index;
  gdouble value;
  if (!_resin_v8_args_parse (args, "in", &index, &value))
    return;

  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  auto status = sqlite3_bind_double (self->handle, index, value);
  if (status != SQLITE_OK)
    _resin_v8_throw (isolate, "%s", sqlite3_errstr (status));
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_statement_bind_text, ResinStatement)
{
  gint index;
  gchar * value;
  if (!_resin_v8_args_parse (args, "is", &index, &value))
    return;

  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  auto status = sqlite3_bind_text (self->handle, index, value, -1, g_free);
  if (status != SQLITE_OK)
    _resin_v8_throw (isolate, "%s", sqlite3_errstr (status));
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_statement_bind_blob, ResinStatement)
{
  gint index;
  GBytes * bytes;
  if (!_resin_v8_args_parse (args, "iB~", &index, &bytes))
    return;

  gsize size;
  auto data = g_bytes_unref_to_data (bytes, &size);

  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  auto status = sqlite3_bind_blob64 (self->handle, index, data, size, g_free);
  if (status != SQLITE_OK)
    _resin_v8_throw (isolate, "%s", sqlite3_errstr (status));
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_statement_bind_null, ResinStatement)
{
  gint index;
  if (!_resin_v8_args_parse (args, "i", &index))
    return;

  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  auto status = sqlite3_bind_null (self->handle, index);
  if (status != SQLITE_OK)
    _resin_v8_throw (isolate, "%s", sqlite3_errstr (status));
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_statement_step, ResinStatement)
{
  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  auto status = sqlite3_step (self->handle);
  switch (status)
  {
    case SQLITE_ROW:
      info.GetReturnValue ().Set (resin_parse_row (isolate, self->handle));
      break;
    case SQLITE_DONE:
      info.GetReturnValue ().SetNull ();
      break;
    default:
      _resin_v8_throw (isolate, "%s", sqlite3_errstr (status));
      break;
  }
}

RESINJS_DEFINE_CLASS_METHOD (resinjs_statement_reset, ResinStatement)
{
  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  auto status = sqlite3_reset (self->handle);
  if (status != SQLITE_OK)
    _resin_v8_throw (isolate, "%s", sqlite3_errstr (status));
}

static Local<Object>
resin_statement_new (sqlite3_stmt * handle,
                   ResinV8Database * module)
{
  auto isolate = module->core->isolate;
  auto context = isolate->GetCurrentContext ();

  auto constructor = Local<FunctionTemplate>::New (isolate,
      *module->statement);
  auto object = constructor->GetFunction (context).ToLocalChecked ()
      ->NewInstance (context, 0, nullptr).ToLocalChecked ();

  auto statement = g_slice_new (ResinStatement);
  statement->wrapper = new Global<Object> (isolate, object);
  statement->wrapper->SetWeak (statement, resin_statement_on_weak_notify,
      WeakCallbackType::kParameter);
  statement->handle = handle;
  statement->module = module;

  object->SetAlignedPointerInInternalField (0, statement,
      kEmbedderDataTypeTagDefault);

  g_hash_table_add (module->statements, statement);

  return object;
}

static void
resin_statement_free (ResinStatement * self)
{
  ResinV8InterceptorIgnoreScope interceptor_ignore_scope;

  delete self->wrapper;

  sqlite3_finalize (self->handle);

  g_slice_free (ResinStatement, self);
}

static void
resin_statement_on_weak_notify (const WeakCallbackInfo<ResinStatement> & info)
{
  HandleScope handle_scope (info.GetIsolate ());
  auto self = info.GetParameter ();
  g_hash_table_remove (self->module->statements, self);
}

static Local<Array>
resin_parse_row (Isolate * isolate,
               sqlite3_stmt * statement)
{
  auto context = isolate->GetCurrentContext ();

  auto num_columns = sqlite3_column_count (statement);
  auto row = Array::New (isolate, num_columns);

  for (gint index = 0; index != num_columns; index++)
  {
    auto column = resin_parse_column (isolate, statement, index);
    row->Set (context, index, column).Check ();
  }

  return row;
}

static Local<Value>
resin_parse_column (Isolate * isolate,
                  sqlite3_stmt * statement,
                  guint index)
{
  switch (sqlite3_column_type (statement, index))
  {
    case SQLITE_INTEGER:
      return Number::New (isolate, sqlite3_column_int64 (statement, index));
    case SQLITE_FLOAT:
      return Number::New (isolate, sqlite3_column_double (statement, index));
    case SQLITE_TEXT:
      return String::NewFromUtf8 (isolate,
          (const char *) sqlite3_column_text (statement, index),
          NewStringType::kNormal).ToLocalChecked ();
    case SQLITE_BLOB:
    {
      auto size = sqlite3_column_bytes (statement, index);
      auto data = g_memdup2 (sqlite3_column_blob (statement, index), size);
      return _resin_v8_array_buffer_new_take (isolate, data, size);
    }
    case SQLITE_NULL:
      return Null (isolate);
    default:
      g_assert_not_reached ();
  }

  return Local<Value> ();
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
