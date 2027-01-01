portal_sources = [
  'portal.vala',
  binary_metadata_sources['kestrel-portal'],
]

extra_deps = []
if tls_provider_dep.found()
  extra_deps += tls_provider_dep
endif

raw_portal = executable('kestrel-portal-raw', portal_sources,
  vala_args: [core_vala_args, tls_provider_vala_args, '--pkg=posix'],
  link_args: executable_no_exports_link_args,
  link_depends: executable_no_exports_link_depends,
  dependencies: [core_dep] + extra_deps,
)

custom_target('kestrel-portal',
  input: [raw_portal, 'kestrel-portal.xcent'],
  output: 'kestrel-portal' + exe_suffix,
  command: post_process + ['executable', 'com.kestrel.Portal', '@INPUT1@'],
  install: true,
  install_dir: get_option('bindir'),
)
