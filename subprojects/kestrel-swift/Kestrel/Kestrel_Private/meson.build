kestrel_private_depends = []
if kestrel_core_dep.type_name() == 'internal'
  # XXX: Cannot get our custom_target() to depend on kestrel_core_dep itself
  kestrel_private_depends += subproject('kestrel-core').get_variable('core_api')
endif

kestrel_private_modulemap = custom_target('modulemap',
  output: 'module.modulemap',
  command: [
    python,
    files('generate-modulemap.py'),
    '@OUTPUT@',
    kestrel_core_dep.get_variable('kestrel_includedir') / 'kestrel-core.h',
  ],
  depends: kestrel_private_depends,
)

kestrel_private_dep = declare_dependency(
  sources: kestrel_private_modulemap,
  dependencies: kestrel_core_dep,
)
