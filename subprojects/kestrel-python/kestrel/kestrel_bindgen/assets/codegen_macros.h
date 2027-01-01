#define PYKESTREL_TYPE(name) \
  (&_PYKESTREL_TYPE_VAR (name, type))
#define PYKESTREL_TYPE_OBJECT(name) \
  PYKESTREL_TYPE (name)->object
#define _PYKESTREL_TYPE_VAR(name, var) \
  G_PASTE (G_PASTE (G_PASTE (Py, name), _), var)
#define PYKESTREL_DEFINE_BASETYPE(pyname, cname, destroy_func, ...) \
  _PYKESTREL_DEFINE_TYPE_SLOTS (cname, __VA_ARGS__); \
  _PYKESTREL_DEFINE_TYPE_SPEC (cname, pyname, Py_TPFLAGS_DEFAULT | Py_TPFLAGS_BASETYPE); \
  static PyGObjectType _PYKESTREL_TYPE_VAR (cname, type) = \
  { \
    .parent = NULL, \
    .object = NULL, \
    .destroy = destroy_func, \
  }
#define PYKESTREL_DEFINE_TYPE(pyname, cname, parent_cname, destroy_func, ...) \
  _PYKESTREL_DEFINE_TYPE_SLOTS (cname, __VA_ARGS__); \
  _PYKESTREL_DEFINE_TYPE_SPEC (cname, pyname, Py_TPFLAGS_DEFAULT | Py_TPFLAGS_BASETYPE); \
  static PyGObjectType _PYKESTREL_TYPE_VAR (cname, type) = \
  { \
    .parent = PYKESTREL_TYPE (parent_cname), \
    .object = NULL, \
    .destroy = destroy_func, \
  }
#define PYKESTREL_DEFINE_GC_TYPE(pyname, cname, parent_cname, destroy_func, ...) \
  _PYKESTREL_DEFINE_TYPE_SLOTS (cname, __VA_ARGS__); \
  _PYKESTREL_DEFINE_TYPE_SPEC (cname, pyname, Py_TPFLAGS_DEFAULT | Py_TPFLAGS_BASETYPE | Py_TPFLAGS_HAVE_GC); \
  static PyGObjectType _PYKESTREL_TYPE_VAR (cname, type) = \
  { \
    .parent = PYKESTREL_TYPE (parent_cname), \
    .object = NULL, \
    .destroy = destroy_func, \
  }
#define PYKESTREL_REGISTER_TYPE(cname, gtype) \
  G_BEGIN_DECLS \
  { \
    PyGObjectType * t = PYKESTREL_TYPE (cname); \
    t->object = PyType_FromSpecWithBases (&_PYKESTREL_TYPE_VAR (cname, spec), \
        (t->parent != NULL) ? PyTuple_Pack (1, t->parent->object) : NULL); \
    PyGObject_register_type (gtype, t); \
    Py_IncRef (t->object); \
    PyModule_AddObject (module, G_STRINGIFY (cname), t->object); \
  } \
  G_END_DECLS
#define _PYKESTREL_DEFINE_TYPE_SPEC(cname, pyname, type_flags) \
  static PyType_Spec _PYKESTREL_TYPE_VAR (cname, spec) = \
  { \
    .name = pyname, \
    .basicsize = sizeof (G_PASTE (Py, cname)), \
    .itemsize = 0, \
    .flags = type_flags, \
    .slots = _PYKESTREL_TYPE_VAR (cname, slots), \
  }
#define _PYKESTREL_DEFINE_TYPE_SLOTS(cname, ...) \
  static PyType_Slot _PYKESTREL_TYPE_VAR (cname, slots)[] = \
  { \
    __VA_ARGS__ \
    { 0 }, \
  }

#define PYKESTREL_DECLARE_EXCEPTION(error_code, name) \
  G_STMT_START \
  { \
    PyObject * exception = PyErr_NewException ("kestrel." name "Error", NULL, NULL); \
    g_hash_table_insert (kestrel_exception_by_error_code, GINT_TO_POINTER (error_code), exception); \
    Py_IncRef (exception); \
    PyModule_AddObject (module, name "Error", exception); \
  } \
  G_STMT_END

#define PY_GOBJECT(o) ((PyGObject *) (o))
#define PY_GOBJECT_HANDLE(o) (PY_GOBJECT (o)->handle)
#define PY_GOBJECT_SIGNAL_CLOSURE(o) ((PyGObjectSignalClosure *) (o))

#define PyKestrel_RETURN_NONE \
  G_STMT_START \
  { \
    Py_IncRef (Py_None); \
    return Py_None; \
  } \
  G_STMT_END
