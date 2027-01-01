subdir('assets')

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
    'kestrel.ts',
    'kestrel_binding.d.ts',
    'kestrel_binding.c',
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
      'kestrel_bindgen' / 'assets' / 'codegen_helpers.c',
      'kestrel_bindgen' / 'assets' / 'codegen_helpers.ts',
      'kestrel_bindgen' / 'assets' / 'codegen_prototypes.h',
      'kestrel_bindgen' / 'assets' / 'codegen_types.h',
      'kestrel_bindgen' / 'assets' / 'customization_facade.exports',
      'kestrel_bindgen' / 'assets' / 'customization_facade.ts',
      'kestrel_bindgen' / 'assets' / 'customization_helpers.imports',
      'kestrel_bindgen' / 'assets' / 'customization_helpers.ts',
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
    '--output-ts=@OUTPUT0@',
    '--output-dts=@OUTPUT1@',
    '--output-c=@OUTPUT2@',
  ],
  env: env,
  install: true,
  install_dir: [
    false,
    pkg_install_dir / 'build' / 'src',
    false,
  ],
)

custom_target('js',
  input: [
    code[0],
    code[1],
  ],
  output: [
    'kestrel.js',
    'kestrel.d.ts',
  ],
  command: [
    python,
    files('tsc.py'),
    '@OUTDIR@',
    '@PRIVATE_DIR@',
    npm,
    adjusted_package_json,
    package_lock_json,
    tsconfig_json,
    '@INPUT@',
  ],
  install: true,
  install_dir: pkg_install_dir / 'build' / 'src',
)

kestrel_binding_sources = [
  code[2],
  files('win_delay_load_hook.c'),
]

if system == 'windows'
  if cc.get_argument_syntax() != 'msvc'
    symfile = 'addon.symbols'
    extra_link_args += '-Wl,--retain-symbols-file,' + meson.current_source_dir() / symfile
    extra_link_depends += files(symfile)
  endif
elif system == 'darwin'
  symlist = 'addon.symbols'
  extra_link_args += '-Wl,-exported_symbols_list,' + meson.current_source_dir() / symlist
  extra_link_depends += files(symlist)
else
  symscript = 'addon.version'
  extra_link_args += '-Wl,--version-script,' + meson.current_source_dir() / symscript
  extra_link_depends += files(symscript)
endif
