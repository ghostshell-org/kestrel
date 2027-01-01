devkit_outputs = [
  'kestrel-resinjs.h',
  static_lib_prefix + 'kestrel-resinjs' + static_lib_suffix,
  'kestrel-resinjs-example.c',
]

if cc.get_argument_syntax() == 'msvc'
  devkit_outputs += [
    'kestrel-resinjs-example.sln',
    'kestrel-resinjs-example.vcxproj',
    'kestrel-resinjs-example.vcxproj.filters',
  ]
endif

custom_target('resinjs-devkit',
  input: [resin, resin_heap, resin_prof, resinjs],
  output: devkit_outputs,
  command: [
    mkdevkit,
    'kestrel-resinjs',
    f'@host_os@-@host_arch@@host_config@',
    meson.current_build_dir(),
  ] + devkit_options,
  install: true,
  install_dir: get_option('libdir') / kestrel_libdir_name / 'devkits' / 'resinjs'
)
