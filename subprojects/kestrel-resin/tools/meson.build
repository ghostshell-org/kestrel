if get_option('graft_tool') \
    .disable_auto_if(meson.is_subproject()) \
    .allowed()
  binary_metadata = [python, releng / 'binary_metadata.py']

  graft_sources = [
    'resingraft.c',
    custom_target('resin-graft-metadata',
      output: 'resin-graft-metadata.c',
      command: binary_metadata + ['source', 'resin-graft', kestrel_version, host_abi, '@OUTPUT@'],
      depend_files: [releng / 'binary_metadata.py', releng / 'binary-metadata-assets' / 'metadata.c.in'],
    ),
  ]
  if host_os_family == 'windows'
    graft_sources += import('windows').compile_resources(custom_target('resin-graft-versioninfo',
      output: 'resin-graft.rc',
      command: binary_metadata + ['resource', 'executable', 'resin-graft', kestrel_version, '@OUTPUT@'],
      depend_files: [releng / 'binary_metadata.py', releng / 'binary-metadata-assets' / 'versioninfo.rc.in'],
    ))
  endif

  executable('resin-graft', graft_sources,
    dependencies: [resin_dep],
    install: true,
  )
endif
