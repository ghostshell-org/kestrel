project('kestrel-net', 'c',
  version: run_command(find_program('python3'), files('tools' / 'detect-version.py'),
    capture: true,
    check: true).stdout().strip(),
  meson_version: '>=1.4.0',
  default_options: [],
)

kestrel_core_dep = dependency('kestrel-core-1.0', default_options: [
  'kestrel_version=' + meson.project_version()
])

subdir('tools/girtool')
subdir('src')