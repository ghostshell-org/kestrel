devkit_outputs = [
  'kestrel-resin.h',
  static_lib_prefix + 'kestrel-resin' + static_lib_suffix,
  'kestrel-resin-example.c',
]

if cc.get_argument_syntax() == 'msvc'
  devkit_outputs += [
    'kestrel-resin-example.sln',
    'kestrel-resin-example.vcxproj',
    'kestrel-resin-example.vcxproj.filters',
  ]
endif

custom_target('resin-devkit',
  input: resin,
  output: devkit_outputs,
  command: [
    mkdevkit,
    'kestrel-resin',
    f'@host_os@-@host_arch@@host_config@',
    meson.current_build_dir(),
  ] + devkit_options,
  install: true,
  install_dir: get_option('libdir') / kestrel_libdir_name / 'devkits' / 'resin'
)
