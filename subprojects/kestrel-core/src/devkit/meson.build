devkit_outputs = [
  'kestrel-core.gir',
  'kestrel-core.h',
  static_lib_prefix + 'kestrel-core' + static_lib_suffix,
  'kestrel-core-example.c',
]

if host_toolchain == 'microsoft'
  devkit_outputs += [
    'kestrel-core-example.sln',
    'kestrel-core-example.vcxproj',
    'kestrel-core-example.vcxproj.filters',
  ]
endif

custom_target('core-devkit',
  input: [core_public_h, core_public_vapi, core_public_lib],
  output: devkit_outputs,
  command: [
    mkdevkit,
    'kestrel-core',
    f'@host_os@-@host_arch@',
    meson.current_build_dir(),
  ] + devkit_options,
  install: true,
  install_dir: get_option('libdir') / kestrel_libdir_name / 'devkits' / 'core'
)
