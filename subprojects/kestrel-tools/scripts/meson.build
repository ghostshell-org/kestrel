scripts = [
  ['kestrel', 'repl'],
  ['kestrel-apk', 'apk'],
  ['kestrel-compile', 'compiler'],
  ['kestrel-create', 'create'],
  ['kestrel-discover', 'discover'],
  ['kestrel-itrace', 'itracer'],
  ['kestrel-join', 'join'],
  ['kestrel-kill', 'kill'],
  ['kestrel-ls', 'ls'],
  ['kestrel-ls-devices', 'lsd'],
  ['kestrel-pm', 'pm'],
  ['kestrel-ps', 'ps'],
  ['kestrel-pull', 'pull'],
  ['kestrel-push', 'push'],
  ['kestrel-rm', 'rm'],
  ['kestrel-strace', 'stracer'],
  ['kestrel-trace', 'tracer'],
]

common_cdata = configuration_data()
common_cdata.set('PYTHON', python.full_path())
common_cdata.set('pythondir', python.get_install_dir())

foreach s : scripts
  cdata = configuration_data()
  cdata.merge_from(common_cdata)
  cdata.set('module', s.get(1))

  generated_script = configure_file(
    input: 'script.in',
    output: s.get(0),
    configuration: cdata,
  )

  install_data(generated_script,
    install_dir: get_option('bindir'),
    install_mode: 'rwxr-xr-x',
  )
endforeach
