fs = import('fs')

if kestrel_core_dep.type_name() == 'internal'
  kestrel_core_subprj = subproject('kestrel-core')
  kestrel_gir = kestrel_core_subprj.get_variable('core_public_gir')
  girdir = fs.parent(kestrel_gir)
else
  girdir = kestrel_core_dep.get_variable('kestrel_girdir')
  kestrel_gir = girdir / 'Kestrel-1.0.gir'
endif

generate_bindings = custom_target('generate-bindings',
  input: [
    kestrel_gir
  ],
  output: ['Kestrel-1.0'],
  command: [
    girtool,
    'generate',
    '--search-path-linux', girdir,
    '--search-path-macos', girdir,
    '--search-path-windows', girdir,
    '--output', meson.current_build_dir(),
    kestrel_gir.full_path()
  ]
)

copy_bindings = custom_target('copy-bindings',
  input: [
    files('helper.py')
  ],
  output: 'copybindings.stamp',
  depends: [generate_bindings],
  command: [
    find_program('python3'),
    files('helper.py'),
    '--bindings-in', generate_bindings,
    '--bindings-out', meson.current_source_dir(),
    '--dummy-output-file', '@OUTPUT@',
  ]
)

build_library_bindings = custom_target(
  'build-library-bindings',
  build_by_default: true,
  input: [
    files(
      'Kestrel.NET.Bindings.csproj'
    )
  ],
  output: 'Kestrel.NET.Bindings.' + meson.project_version() + '.nupkg',
  depends: [copy_bindings],
  command: [
    'dotnet',
    'pack',
    '-o', meson.current_build_dir(),
    '-c', 'Release',
    '-p:VersionPrefix=' + meson.project_version(),
    files('Kestrel.NET.Bindings.csproj')
  ]
)