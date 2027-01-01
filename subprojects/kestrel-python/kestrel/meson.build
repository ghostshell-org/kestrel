if kestrel_core_dep.type_name() == 'internal'
  kestrel_core_subprj = subproject('kestrel-core')
  kestrel_gir = kestrel_core_subprj.get_variable('core_public_gir')
  glib_gir = kestrel_core_subprj.get_variable('glib_gir')
  gobject_gir = kestrel_core_subprj.get_variable('gobject_gir')
  gio_gir = kestrel_core_subprj.get_variable('gio_gir')
else
  girdir = kestrel_core_dep.get_variable('kestrel_girdir')
  kestrel_gir = girdir / 'Kestrel-1.0.gir'
  glib_gir = girdir / 'GLib-2.0.gir'
  gobject_gir = girdir / 'GObject-2.0.gir'
  gio_gir = girdir / 'Gio-2.0.gir'
endif

env = environment()
env.set('PYTHONPATH', [meson.current_source_dir(), meson.project_source_root() / 'kestrel-bindgen'])

code = custom_target('binding-code',
  output: [
    '__init__.py',
    '_kestrel.pyi',
    'extension.c',
    'aio.py',
  ],
  input: [
    kestrel_gir,
    glib_gir,
    gobject_gir,
    gio_gir,
    files(
      'kestrel_bindgen' / '__init__.py',
      'kestrel_bindgen' / '__main__.py',
      'kestrel_bindgen' / 'cli.py',
      'kestrel_bindgen' / 'codegen.py',
      'kestrel_bindgen' / 'customization.py',
      'kestrel_bindgen' / 'loader.py',
      'kestrel_bindgen' / 'model.py',
      'kestrel_bindgen' / 'assets' / 'codegen_gobject_globals.c',
      'kestrel_bindgen' / 'assets' / 'codegen_gobject_methods.c',
      'kestrel_bindgen' / 'assets' / 'codegen_gobject_prototypes.h',
      'kestrel_bindgen' / 'assets' / 'codegen_macros.h',
      'kestrel_bindgen' / 'assets' / 'codegen_structs.h',
      'kestrel_bindgen' / 'assets' / 'codegen_typedefs.h',
      'kestrel_bindgen' / 'assets' / 'facade_toplevel.py',
      'kestrel_bindgen' / 'assets' / 'facade_toplevel_aio.py',
      'kestrel_bindgen' / 'assets' / 'facade_cancellable.py',
      'kestrel_bindgen' / 'assets' / 'facade_cancellable_aio.py',
      'kestrel_bindgen' / 'assets' / 'facade_cancellable_helpers.py',
      'kestrel_bindgen' / 'assets' / 'facade_cancellable_helpers_aio.py',
      'kestrel_bindgen' / 'assets' / 'facade_device_members.py',
      'kestrel_bindgen' / 'assets' / 'facade_device_members_aio.py',
      'kestrel_bindgen' / 'assets' / 'facade_device_manager_members.py',
      'kestrel_bindgen' / 'assets' / 'facade_device_manager_members_aio.py',
      'kestrel_bindgen' / 'assets' / 'facade_bus.py',
      'kestrel_bindgen' / 'assets' / 'facade_bus_aio.py',
      'kestrel_bindgen' / 'assets' / 'facade_portal.py',
      'kestrel_bindgen' / 'assets' / 'facade_portal_aio.py',
      'kestrel_bindgen' / 'assets' / 'facade_rpc_helpers.py',
      'kestrel_bindgen' / 'assets' / 'facade_rpc_helpers_aio.py',
      'kestrel_bindgen' / 'assets' / 'facade_rpc_members.py',
      'kestrel_bindgen' / 'assets' / 'facade_rpc_members_aio.py',
      'kestrel_bindgen' / 'assets' / 'facade_iostream.py',
      'kestrel_bindgen' / 'assets' / 'facade_iostream_aio.py',
      'kestrel_bindgen' / 'assets' / 'facade_interface.py',
      'kestrel_bindgen' / 'assets' / 'facade_interface_aio.py',
      'kestrel_bindgen' / 'assets' / 'codegen_endpoint_parameters.c',
    ),
    files(
      meson.project_source_root() / 'kestrel-bindgen' / 'kestrel_bindgen_core' / '__init__.py',
      meson.project_source_root() / 'kestrel-bindgen' / 'kestrel_bindgen_core' / 'loader.py',
      meson.project_source_root() / 'kestrel-bindgen' / 'kestrel_bindgen_core' / 'model.py',
      meson.project_source_root() / 'kestrel-bindgen' / 'kestrel_bindgen_core' / 'naming.py',
    ),
  ],
  command: [
    python, '-m', 'kestrel_bindgen',
    '--kestrel-gir=@INPUT0@',
    '--glib-gir=@INPUT1@',
    '--gobject-gir=@INPUT2@',
    '--gio-gir=@INPUT3@',
    '--output-py=@OUTPUT0@',
    '--output-pyi=@OUTPUT1@',
    '--output-c=@OUTPUT2@',
    '--output-aio=@OUTPUT3@',
  ],
  env: env,
  install: true,
  install_dir: [
    python.get_install_dir() / 'kestrel',
    python.get_install_dir() / 'kestrel',
    false,
    python.get_install_dir() / 'kestrel',
  ]
)

py_sources = [
  'py.typed',
]
python.install_sources(py_sources, subdir: 'kestrel', pure: false)

extra_link_args = []
if host_os_family == 'darwin'
  extra_link_args += '-Wl,-exported_symbol,_PyInit__kestrel'
elif host_os_family != 'windows'
  extra_link_args += '-Wl,--version-script,' + meson.current_source_dir() / 'extension.version'
endif

extension = python.extension_module('_kestrel', code[2],
  limited_api: '3.7',
  c_args: kestrel_component_cflags,
  link_args: extra_link_args,
  dependencies: [python_dep, kestrel_core_dep, os_deps],
  install: true,
  subdir: 'kestrel',
)
