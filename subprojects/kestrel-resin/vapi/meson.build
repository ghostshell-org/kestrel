vapis = [
  'kestrel-resin-@0@.vapi'.format(api_version),
  'kestrel-resin-heap-@0@.vapi'.format(api_version),
]

if host_os_family == 'windows'
  vapis += ['kestrel-resin-windows-@0@.vapi'.format(api_version)]
endif

if host_os_family == 'darwin'
  vapis += ['kestrel-resin-darwin-@0@.vapi'.format(api_version)]
endif

if host_os_family == 'linux'
  vapis += ['kestrel-resin-linux-@0@.vapi'.format(api_version)]
endif

if host_os == 'android'
  vapis += ['kestrel-resin-android-@0@.vapi'.format(api_version)]
endif

if host_os_family == 'freebsd'
  vapis += ['kestrel-resin-freebsd-@0@.vapi'.format(api_version)]
endif

if have_resinjs
  vapis += [
    'kestrel-resinjs-@0@.vapi'.format(api_version),
    'kestrel-resinjs-inspector-@0@.vapi'.format(api_version),
  ]
endif

install_data(vapis, install_dir: get_option('prefix') / get_option('datadir') / 'vala' / 'vapi')
