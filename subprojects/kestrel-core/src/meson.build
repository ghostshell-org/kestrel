base_sources = [
  'kestrel.vala',
  'linux-kernel-image.vala',
  'xnu-kernelcache.vala',
  'kestrel-glue.c',
  'package-manager.vala',
  'binary-metadata.vala',
  'control-service.vala',
  'portal-service.vala',
  'host-session-service.vala',
  'agent-container.vala',
  'adb.vala',
  'system.vala',
]

if host_os_family == 'darwin'
  base_sources += 'darwin' / 'system-darwin.m'
else
  base_sources += host_os_family / f'system-@host_os_family@.c'
endif
if host_os_family == 'windows'
  base_sources += 'windows' / 'icon-helpers.c'
elif host_os_family == 'darwin'
  base_sources += 'darwin' / 'icon-helpers.m'
endif

backend_sources = []
backend_vala_args = []
backend_vala_args_private = []
backend_libs = []
backend_deps = []

if host_os == 'android' or have_droidy_backend or have_barebone_backend
  subdir('android-helper')

  helpers_native_prefix = 'linux' / 'helpers' / 'artifacts' / 'native'
  fs = import('fs')
  android_data = custom_target('kestrel-data-android',
    input: [
      'android.resources',
      android_helper_dex,
      fs.copyfile(helpers_native_prefix / 'x86' / 'zymbiote.elf', 'zymbiote-x86.elf'),
      fs.copyfile(helpers_native_prefix / 'x86_64' / 'zymbiote.elf', 'zymbiote-x86_64.elf'),
      fs.copyfile(helpers_native_prefix / 'arm' / 'zymbiote.elf', 'zymbiote-arm.elf'),
      fs.copyfile(helpers_native_prefix / 'arm64' / 'zymbiote.elf', 'zymbiote-arm64.elf'),
    ],
    output: [
      'kestrel-data-android.vapi',
      'kestrel-data-android.h',
      'kestrel-data-android.c',
      'kestrel-data-android-blob' + resource_blob_extension,
    ],
    command: [
      resource_compiler_cmd_array,
      '-c', '@INPUT0@',
      '-o', meson.current_build_dir() / 'kestrel-data-android',
      '@INPUT1@',
      '@INPUT2@',
      '@INPUT3@',
      '@INPUT4@',
      '@INPUT5@',
    ],
  )
  backend_sources += [android_data]
endif

if have_local_backend
  post_process_helper = post_process + ['executable', 'com.kestrel.Helper']

  embed_helper = [
    python,
    files('embed-helper.py'),
    host_os,
    host_arch,
    host_toolchain,
    resource_compiler,
    '>>>', lipo, '<<<',
    meson.current_build_dir(),
    '@PRIVATE_DIR@',
    '@INPUT0@',
  ]

  if helper_emulated_modern == 'auto'
    helper_emulated_modern = ''
  endif

  if helper_emulated_legacy == 'auto'
    helper_emulated_legacy = ''
  endif

  if host_os_family == 'windows'
    backend_sources += [
      'windows' / 'windows-host-session.vala',
      'windows' / 'windows-host-session-glue.c',
      'windows' / 'winjector.vala',
      'windows' / 'winjector-glue.c',
      'windows' / 'kestrel-helper-process.vala',
      'windows' / 'kestrel-helper-process-glue.c',
      'windows' / 'access-helpers.c',
    ]
    backend_vala_args += '--pkg=kestrel-resin-windows-1.0'

    helper_backend_sources = [
      'windows' / 'kestrel-helper-backend.vala',
      'windows' / 'kestrel-helper-backend-glue.c',
      'windows' / 'kestrel-helper-types.vala',
      'windows' / 'wait-handle-source.c',
    ]
    helper_backend_vala_args = [
      base_vala_args,
      '--pkg=kestrel-resin-windows-1.0',
    ]
    helper_backend = static_library('kestrel-helper-backend', helper_backend_sources,
      vala_args: helper_backend_vala_args,
      c_args: kestrel_component_cflags,
      dependencies: [gio_dep, gee_dep, resin_dep, base_dep, pipe_dep],
    )
    backend_libs += helper_backend

    helper_sources = [
      'windows' / 'kestrel-helper-service.vala',
      'windows' / 'kestrel-helper-service-glue.c',
    ]
    raw_helper = executable('kestrel-helper-raw', helper_sources,
      vala_args: helper_backend_vala_args,
      link_with: helper_backend,
      dependencies: [gio_dep, gee_dep, resin_dep, base_dep, pipe_dep],
    )

    helper = custom_target('kestrel-helper',
      input: raw_helper,
      output: helper_name,
      command: post_process_helper,
      build_by_default: true,
      install: assets_mode == 'installed',
      install_dir: asset_dir,
    )

    if assets_mode == 'installed'
      # kestrel-resin already has install_data() rules for these, but
      # releng/meson_make installs with --skip-subprojects when
      # default_library=shared (to keep other subproject artifacts
      # like capstone out of the prefix), so re-install them here
      # alongside the agent / helper where host sessions look for
      # them at runtime.
      install_data(
        resin_dep.get_variable('kestrel_dbghelp_prefix') / host_abi / 'dbghelp.dll',
        install_dir: asset_dir,
      )
      install_data(
        resin_dep.get_variable('kestrel_symsrv_prefix') / host_abi / 'symsrv.dll',
        install_dir: asset_dir,
      )
    endif

    if assets_mode == 'embedded'
      if helper_modern == 'auto'
        helper_modern = host_is_modern ? helper : ''
      endif

      if helper_legacy == 'auto'
        helper_legacy = host_is_modern ? '' : helper
      endif

      helper_process_data = custom_target('kestrel-data-helper-process',
        input: 'helper.resources',
        output: [
          'kestrel-data-helper-process.vapi',
          'kestrel-data-helper-process.h',
          'kestrel-data-helper-process.c',
          'kestrel-data-helper-process-blob' + resource_blob_extension,
        ],
        command: embed_helper + [helper_modern, helper_legacy, helper_emulated_modern, helper_emulated_legacy],
        depends: helper_depends,
      )
      backend_sources += [helper_process_data]
    endif
  endif

  if host_os_family == 'darwin'
    subdir('darwin' / 'agent' / 'reportcrash')
    subdir('darwin' / 'agent' / 'osanalytics')

    backend_sources += [
      'darwin' / 'darwin-host-session.vala',
      'darwin' / 'darwin-host-session-glue.m',
      'darwin' / 'fruitjector.vala',
      'darwin' / 'kestrel-helper-process.vala',
    ]

    darwin_data = custom_target('kestrel-data-darwin',
      input: [
        'darwin' / 'kestrel-darwin.resources',
        'darwin' / 'agent' / 'launchd.js',
        'darwin' / 'agent' / 'xpcproxy.js',
        reportcrash_js,
        osanalytics_js,
      ],
      output: [
        'kestrel-data-darwin.vapi',
        'kestrel-data-darwin.h',
        'kestrel-data-darwin.c',
        'kestrel-data-darwin-blob' + resource_blob_extension,
      ],
      command: [
        resource_compiler_cmd_array,
        '-c', '@INPUT0@',
        '-o', meson.current_build_dir() / 'kestrel-data-darwin',
        '@INPUT1@',
        '@INPUT2@',
        '@INPUT3@',
        '@INPUT4@',
      ],
    )
    backend_sources += [darwin_data]

    helper_backend_sources = [
      'darwin' / 'kestrel-helper-types.vala',
      'darwin' / 'policy-softener.vala',
      'darwin' / 'policy-softener-glue.c',
    ]
    if host_os in ['macos', 'ios', 'tvos', 'xros']
      helper_backend_sources += [
        'darwin' / 'kestrel-helper-backend.vala',
        'darwin' / 'kestrel-helper-backend-glue.m',
        'darwin' / 'policyd.c',
        'darwin' / 'policyd-client.c',
      ]
    else
      helper_backend_sources += [
        'darwin' / 'kestrel-helper-null-backend.vala',
      ]
    endif
    if host_os in ['ios', 'tvos', 'xros']
      helper_backend_sources += [
        'darwin' / 'springboard.m',
        'darwin' / 'substituted-client.c',
        'darwin' / 'substituted2-client.c',
      ]
    endif
    helper_backend_vala_args = base_vala_args
    helper_backend = static_library('kestrel-helper-backend', helper_backend_sources,
      c_args: kestrel_component_cflags,
      vala_args: [
        helper_backend_vala_args,
        resin_vala_args,
        '--pkg=kestrel-resin-darwin-1.0',
        '--pkg=gmodule-2.0',
        '--pkg=gio-unix-2.0',
        '--pkg=posix',
      ],
      dependencies: [gmodule_dep, gio_dep, gio_unix_dep, gee_dep, resin_dep, base_dep, pipe_dep],
    )
    backend_libs += [helper_backend]

    helper_sources = [
      'darwin' / 'kestrel-helper-service.vala',
      'darwin' / 'kestrel-helper-service-glue.m',
    ]
    helper_symlist = 'darwin' / 'kestrel-helper.symbols'
    helper_link_args = ['-Wl,-exported_symbols_list,' + meson.current_source_dir() / helper_symlist]
    helper_link_depends = [helper_symlist]
    if host_os == 'macos'
      helper_plist = 'darwin' / 'kestrel-helper.plist'
      helper_link_args += ['-Wl,-sectcreate,__TEXT,__info_plist,' + meson.current_source_dir() / helper_plist]
      helper_link_depends += [helper_plist]
    endif
    raw_helper = executable('kestrel-helper-raw', helper_sources,
      vala_args: [helper_backend_vala_args, '--pkg=posix'],
      link_args: [helper_link_args, backend_libs_private],
      link_depends: helper_link_depends,
      link_with: helper_backend,
      dependencies: [gio_dep, gio_unix_dep, gee_dep, resin_dep, base_dep, pipe_dep],
      override_options: ['b_asneeded=false'],
    )

    need_universal_helper = assets_mode == 'installed' and helper_compat != ''

    helper = custom_target('kestrel-helper',
      input: [
        raw_helper,
        'darwin' / 'kestrel-helper.xcent',
      ],
      output: need_universal_helper ? f'@helper_name@-@host_abi@' : helper_name,
      command: post_process_helper + '@INPUT1@',
      build_by_default: true,
      install: assets_mode == 'installed' and not need_universal_helper,
      install_dir: asset_dir,
    )

    if need_universal_helper
      custom_target('kestrel-helper-universal',
        input: helper,
        output: helper_name,
        command: [
          lipo,
          '@INPUT@',
          helper_compat,
          '-create',
          '-output', meson.current_build_dir() / helper_name
        ],
        depends: helper_depends,
        install: true,
        install_dir: asset_dir,
      )
    endif

    if assets_mode == 'embedded'
      if helper_modern == 'auto'
        helper_modern = host_is_modern ? helper : ''
      endif

      if helper_legacy == 'auto'
        helper_legacy = host_is_modern ? '' : helper
      endif

      helper_process_data = custom_target('kestrel-data-helper-process',
        input: 'helper.resources',
        output: [
          'kestrel-data-helper-process.vapi',
          'kestrel-data-helper-process.h',
          'kestrel-data-helper-process.c',
          'kestrel-data-helper-process-blob' + resource_blob_extension,
        ],
        command: embed_helper + [helper_modern, helper_legacy, helper_emulated_modern, helper_emulated_legacy],
        depends: helper_depends,
      )
      backend_sources += [helper_process_data]
    endif
  endif

  if host_os_family == 'linux'
    backend_sources += [
      'linux' / 'linux-host-session.vala',
      'linux' / 'linjector.vala',
      'linux' / 'linjector-glue.c',
      'linux' / 'kestrel-helper-process.vala',
      'linux' / 'supersu.vala',
    ]

    if host_os == 'android'
      backend_vala_args_private += [
        '--pkg=kestrel-resin-android-1.0',
        '--pkg=android',
        '--pkg=jni',
        kestrel_selinux_vala_args,
      ]
      backend_libs += kestrel_selinux
      backend_deps += kestrel_selinux_dep
    endif

    helper_backend_sources = [
      'linux' / 'kestrel-helper-backend.vala',
      'linux' / 'kestrel-helper-backend-glue.c',
      'linux' / 'kestrel-helper-backend-types.c',
      'linux' / 'kestrel-helper-types.vala',
      'linux' / 'spawn-gater.vala',
      'linux' / 'activity-sampler.vala',
      'linux' / 'syscall-tracer.vala',
      'linux' / 'symbol-resolver.vala',
      'linux' / 'proc-maps.vala',
      'linux' / 'mapped-agent.vala',
      'linux' / 'proc-mem-injector.vala',
      'linux' / 'kernel-injector.vala',
    ]
    if host_abi == 'armhf'
      host_lowlevel_abi = 'arm'
    else
      host_lowlevel_abi = host_abi
    endif
    if host_lowlevel_abi == 'arm' and host_machine.endian() == 'big'
      host_lowlevel_abi = 'armbe8'
    elif host_lowlevel_abi == 'arm64' and host_machine.endian() == 'big'
      host_lowlevel_abi = 'arm64be'
    endif
    bpf_arch_map = {
      'armhf': 'arm',
      'armv6kz': 'arm',
      'armbe8': 'armbe',
      'arm64beilp32': 'arm64be',
    }
    bpf_arch = bpf_arch_map.get(host_abi, host_abi)
    helpers_artifacts_dir = 'linux' / 'helpers' / 'artifacts'
    helpers_native_dir = helpers_artifacts_dir / 'native' / host_lowlevel_abi
    helpers_bpf_noarch_dir = helpers_artifacts_dir / 'bpf' / ('noarch-' + host_machine.endian())
    helpers_bpf_arch_dir = helpers_artifacts_dir / 'bpf' / bpf_arch
    helper_backend_data = custom_target('kestrel-data-helper-backend',
      input: [
        'linux' / 'kestrel-helper-backend.resources',
        helpers_native_dir / 'bootstrapper.bin',
        helpers_native_dir / 'loader.bin',
        helpers_bpf_noarch_dir  / 'activity-sampler.elf',
        helpers_bpf_arch_dir  / 'spawn-gater.elf',
        helpers_bpf_arch_dir  / 'syscall-tracer.elf',
      ],
      output: [
        'kestrel-data-helper-backend.vapi',
        'kestrel-data-helper-backend.h',
        'kestrel-data-helper-backend.c',
        'kestrel-data-helper-backend-blob' + resource_blob_extension,
      ],
      command: [
        resource_compiler_cmd_array,
        '-c', '@INPUT0@',
        '-o', meson.current_build_dir() / 'kestrel-data-helper-backend',
        '@INPUT1@',
        '@INPUT2@',
        '@INPUT3@',
        '@INPUT4@',
        '@INPUT5@',
      ],
    )
    helper_backend_sources += [helper_backend_data]
    helper_backend_extra_vala_args = []
    helper_backend_extra_deps = []
    if host_os == 'android'
      helper_backend_extra_vala_args += kestrel_selinux_vala_args
      helper_backend_extra_deps += [kestrel_selinux_dep]
    endif
    helper_backend_vala_args = [
      base_vala_args,
      resin_vala_args,
      '--pkg=posix',
    ]
    helper_backend = static_library('kestrel-helper-backend', helper_backend_sources,
      c_args: kestrel_component_cflags,
      vala_args: [
        helper_backend_vala_args,
        '--pkg=linux',
        '--pkg=kestrel-linux',
        '--pkg=kestrel-resin-linux-1.0',
        helper_backend_extra_vala_args,
      ],
      dependencies: [gio_dep, gio_unix_dep, gee_dep, resin_dep, base_dep] + helper_backend_extra_deps,
    )
    backend_vala_args += helper_backend_vala_args
    backend_libs += [helper_backend]

    helper_sources = [
      'linux' / 'kestrel-helper-service.vala',
    ]
    helper_symscript = 'linux' / 'kestrel-helper.version'
    helper_link_args = ['-Wl,--version-script,' + meson.current_source_dir() / helper_symscript]
    helper_link_depends = [helper_symscript]
    raw_helper = executable('kestrel-helper-raw', helper_sources,
      vala_args: helper_backend_vala_args,
      link_args: helper_link_args,
      link_depends: helper_link_depends,
      link_with: helper_backend,
      dependencies: [gio_dep, gio_unix_dep, gee_dep, resin_dep, base_dep],
    )

    helper = custom_target('kestrel-helper',
      input: raw_helper,
      output: helper_name,
      command: post_process_helper,
      build_by_default: true,
      install: assets_mode == 'installed',
      install_dir: asset_dir,
    )

    if assets_mode == 'embedded'
      if helper_modern == 'auto'
        helper_modern = host_is_modern ? helper : ''
      endif

      if helper_legacy == 'auto'
        helper_legacy = host_is_modern ? '' : helper
      endif

      # For our Linux backend, in-process is as capable as out-of-process, so we
      # only embed a helper if it's for the other architecture.
      if host_is_modern
        helper_modern = ''
      else
        helper_legacy = ''
      endif

      helper_process_data = custom_target('kestrel-data-helper-process',
        input: 'helper.resources',
        output: [
          'kestrel-data-helper-process.vapi',
          'kestrel-data-helper-process.h',
          'kestrel-data-helper-process.c',
          'kestrel-data-helper-process-blob' + resource_blob_extension,
        ],
        command: embed_helper + [helper_modern, helper_legacy, helper_emulated_modern, helper_emulated_legacy],
        depends: helper_depends,
      )
      backend_sources += [helper_process_data]
    endif
  endif

  if host_os_family == 'freebsd'
    backend_sources += 'freebsd' / 'freebsd-host-session.vala'
    if host_is_prospero
      backend_sources += 'prospero' / 'binjector.vala'
      backend_vala_args_private += '--pkg=prospero'
    else
      backend_sources += [
        'freebsd' / 'binjector.vala',
        'freebsd' / 'binjector-glue.c',
      ]
    endif
    backend_vala_args_private += ['--pkg=kestrel-resin-freebsd-1.0', '--pkg=freebsd', '--pkg=posix']
  endif

  if host_os_family == 'qnx'
    backend_sources += [
      'qnx' / 'qnx-host-session.vala',
      'qnx' / 'qinjector.vala',
      'qnx' / 'qinjector-glue.c',
    ]
  endif

  if assets_mode == 'embedded'
    if agent_modern == 'auto'
      agent_modern = host_is_modern ? agent : ''
    endif

    if agent_legacy == 'auto'
      agent_legacy = host_is_modern ? '' : agent
    endif

    if agent_emulated_modern == 'auto'
      agent_emulated_modern = ''
    endif

    if agent_emulated_legacy == 'auto'
      agent_emulated_legacy = ''
    endif

    backend_sources += custom_target('kestrel-data-agent',
      input: 'agent.resources',
      output: [
        'kestrel-data-agent-blob' + resource_blob_extension,
        'kestrel-data-agent.vapi',
        'kestrel-data-agent.h',
        'kestrel-data-agent.c',
      ],
      command: [
        python,
        files('embed-agent.py'),
        host_os,
        host_arch,
        host_toolchain,
        resource_compiler,
        '>>>', lipo, '<<<',
        meson.current_build_dir(),
        '@PRIVATE_DIR@',
        '@INPUT0@',
        agent_modern,
        agent_legacy,
        agent_emulated_modern,
        agent_emulated_legacy,
        resin_dep.get_variable('kestrel_dbghelp_prefix'),
        resin_dep.get_variable('kestrel_symsrv_prefix'),
      ],
      depends: agent_depends,
    )
  endif
endif

if have_simmy_backend
  backend_sources += [
    'simmy' / 'simmy-host-session.vala',
    'simmy' / 'simmy-host-session-glue.m',
    'simmy' / 'text-plist.vala',
  ]

  simmy_data = custom_target('kestrel-data-simmy',
    input: [
      'simmy' / 'kestrel-simmy.resources',
      'simmy' / 'agent' / 'springboard.js',
    ],
    output: [
      'kestrel-data-simmy.vapi',
      'kestrel-data-simmy.h',
      'kestrel-data-simmy.c',
      'kestrel-data-simmy-blob' + resource_blob_extension,
    ],
    command: [
      resource_compiler_cmd_array,
      '-c', '@INPUT0@',
      '-o', meson.current_build_dir() / 'kestrel-data-simmy',
      '@INPUT1@',
    ],
  )
  backend_sources += [simmy_data]
endif

if have_fruity_backend
  backend_sources += [
    'fruity' / 'fruity-host-session.vala',
    'fruity' / 'injector.vala',
  ]
  backend_deps += idun_dep

  if have_idund
    idund = custom_target('kestrel-idund',
      input: idund_raw,
      output: 'idund' + exe_suffix,
      command: post_process + ['executable', 'com.kestrel.Idund'],
      install: assets_mode == 'installed',
      install_dir: get_option('libdir') / kestrel_libdir_name / 'plugins',
    )

    if assets_mode == 'embedded'
      idund_data = custom_target('kestrel-data-idund',
        input: [
          'fruity' / 'idund.resources',
          idund,
        ],
        output: [
          'kestrel-data-idund.vapi',
          'kestrel-data-idund.h',
          'kestrel-data-idund.c',
          'kestrel-data-idund-blob' + resource_blob_extension,
        ],
        command: [
          resource_compiler_cmd_array,
          '-c', '@INPUT0@',
          '-o', meson.current_build_dir() / 'kestrel-data-idund',
          '@INPUT1@',
        ],
      )
      backend_sources += [idund_data]
    endif
  endif
endif

if have_droidy_backend
  backend_sources += [
    'droidy' / 'droidy-host-session.vala',
    'droidy' / 'jdwp.vala',
    'droidy' / 'injector.vala',
    'droidy' / 'axml.vala',
  ]
endif

if have_socket_backend
  backend_sources += [
    'socket' / 'socket-host-session.vala',
  ]
endif

if have_barebone_backend
  subdir('barebone')
endif

icons_data = custom_target('kestrel-data-icons',
  input: [
    'icons.resources',
    'icons' / 'local.png',
    'icons' / 'simmy.png',
    'icons' / 'fruity-network.png',
    'icons' / 'droidy.png',
    'icons' / 'socket.png',
    'icons' / 'barebone.png',
    'icons' / 'portal.png',
  ],
  output: [
    'kestrel-data-icons.vapi',
    'kestrel-data-icons.h',
    'kestrel-data-icons.c',
    'kestrel-data-icons-blob' + resource_blob_extension,
  ],
  command: [
    resource_compiler_cmd_array,
    '-c', '@INPUT0@',
    '-o', meson.current_build_dir() / 'kestrel-data-icons',
    '@INPUT1@',
    '@INPUT2@',
    '@INPUT3@',
    '@INPUT4@',
    '@INPUT5@',
    '@INPUT6@',
    '@INPUT7@',
  ],
)
backend_sources += [icons_data]

if host_os_family != 'windows'
  backend_vala_args_private += '--pkg=posix'
endif

core_extra_link_depends = []

subdir('compiler')

core_sources = base_sources + backend_sources + compiler_sources

internal_libs = [base, netif, pipe] + backend_libs + efni_libs + idun_libs
internal_deps = [base_dep, netif_dep, pipe_dep]

if host_os_family == 'windows'
  gio_platform_vala_args = ['--pkg=gio-windows-2.0', '--pkg=gio-unix-2.0']
  backend_deps += gio_windows_dep
else
  gio_platform_vala_args = ['--pkg=gio-unix-2.0']
  backend_deps += gio_unix_dep
endif

core_deps = [
  glib_dep,
  gobject_dep,
  gmodule_dep,
  gio_dep,
  gee_dep,
  json_glib_dep,
  resin_dep,
  resinjs_inspector_dep,
  tls_provider_dep,
]
core_deps += backend_deps
core_deps += backend_deps_private

core_vala_args = [
  backend_vala_args,
  base_vala_args,
  '--pkg=gio-2.0',
  gio_platform_vala_args,
  '--pkg=json-glib-1.0',
]

core_gir_name = f'Kestrel-@api_version@.gir'

if is_shared
  core_lib_name = f'kestrel-core-@api_version@'
else
  core_lib_name = 'kestrel-core'
endif

core_extra_link_args = backend_libs_private
core_link_whole = []
if is_shared
  core_link_whole += base
  symbol_map_outdir = meson.current_build_dir()
  run_command(python, files('api' / 'generate.py'),
    '--output=symbol-maps',
    symbol_map_outdir,
    check: true,
  )
  if host_os_family == 'windows'
    if host_toolchain == 'microsoft'
      foreach sym : ['kestrel_init', 'kestrel_init_with_runtime', 'kestrel_shutdown', 'kestrel_deinit',
                     'kestrel_get_main_context', 'kestrel_unref', 'kestrel_version', 'kestrel_version_string']
        core_extra_link_args += '/EXPORT:' + sym
      endforeach
    else
      core_extra_link_args += '-Wl,--retain-symbols-file,' + symbol_map_outdir / 'kestrel-core.symbols'
    endif
  elif host_os_family != 'darwin'
    core_extra_link_args += '-Wl,--version-script,' + symbol_map_outdir / 'kestrel-core.version'
  endif
endif

core = library(core_lib_name, core_sources,
  c_args: kestrel_component_cflags,
  vala_header: 'kestrel-core.h',
  vala_vapi: 'kestrel-core.vapi',
  vala_args: [
    core_vala_args,
    backend_vala_args_private,
    base_vala_args,
    resinjs_inspector_vala_args,
    '--pkg=gmodule-2.0',
    '--pkg=libsoup-3.0',
  ],
  vala_gir: core_gir_name,
  link_args: core_extra_link_args,
  link_depends: core_extra_link_depends,
  link_with: backend_libs,
  link_whole: core_link_whole,
  dependencies: core_deps + internal_deps,
  install: is_shared,
)

if is_shared
  core_dep = declare_dependency(
    include_directories: include_directories('.'),
    link_with: [core] + backend_libs,
    dependencies: [gio_dep, gee_dep, json_glib_dep, resin_dep] + backend_deps + internal_deps,
  )
else
  core_dep = declare_dependency(
    include_directories: include_directories('.'),
    link_args: backend_libs_private,
    link_with: [core] + backend_libs,
    dependencies: [gio_dep, gee_dep, json_glib_dep, resin_dep] + backend_deps + internal_deps,
  )
endif

core_build_dir = meson.current_build_dir()
subdir('api')
if 'core' in get_option('devkits')
  subdir('devkit')
endif
