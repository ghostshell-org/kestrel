project('kestrel', 'c',
  version: run_command('releng' / 'kestrel_version.py', check: true).stdout().strip(),
  meson_version: '>=1.1.0',
)

python = import('python').find_installation()

is_cross_build = meson.is_cross_build()
is_watchos = host_machine.subsystem().split('-')[0] == 'watchos'

resin_options = [
  'kestrel_version=' + meson.project_version(),
  'graft_tool=' + (get_option('graft_tool').disable_auto_if(is_cross_build).allowed() ? 'enabled' : 'disabled'),
  'resinjs=enabled',
  'v8=disabled',
]
subproject('kestrel-resin', default_options: resin_options)

core_options = [
  'kestrel_version=' + meson.project_version(),
]
core_options += 'gadget=' + (get_option('gadget').disable_auto_if(not is_cross_build).allowed() ? 'enabled' : 'disabled')
foreach component : ['server', 'portal', 'inject']
  core_options += component + '=' + (get_option(component)
    .disable_auto_if(not is_cross_build)
    .disable_auto_if(is_watchos)
    .allowed() ? 'enabled' : 'disabled')
endforeach
subproject('kestrel-core', default_options: core_options)

ensure_submodules = [python, files('tools' / 'ensure-submodules.py')]

if get_option('kestrel_net') \
    .disable_auto_if(is_cross_build) \
    .allowed()
  dotnet = find_program('dotnet', required: false)
  if get_option('kestrel_net') \
      .disable_auto_if(not dotnet.found()) \
      .allowed()
    run_command(ensure_submodules, 'kestrel-net', check: true)
    subproject('kestrel-net')
  endif
endif

if get_option('kestrel_node') \
    .disable_auto_if(is_cross_build) \
    .allowed()
  run_command(ensure_submodules, 'kestrel-node', check: true)
  subproject('kestrel-node')
endif

if get_option('kestrel_python') \
    .disable_auto_if(is_cross_build) \
    .allowed()
  run_command(ensure_submodules, 'kestrel-python', check: true)
  subproject('kestrel-python')
endif

if get_option('kestrel_swift') \
    .disable_auto_if(is_cross_build) \
    .disable_auto_if(build_machine.system() != 'macos') \
    .allowed()
  run_command(ensure_submodules, 'kestrel-swift', check: true)
  subproject('kestrel-swift')
endif

if get_option('kestrel_qml') \
    .disable_auto_if(is_cross_build) \
    .allowed()
  qt6_dep = dependency('qt6', modules: ['Core'], required: false)
  if get_option('kestrel_qml') \
      .disable_auto_if(not qt6_dep.found()) \
      .allowed()
    run_command(ensure_submodules, 'kestrel-qml', check: true)
    subproject('kestrel-qml')
  endif
endif

if get_option('kestrel_tools') \
    .disable_auto_if(is_cross_build) \
    .allowed()
  run_command(ensure_submodules, 'kestrel-tools', check: true)
  subproject('kestrel-tools')
endif
