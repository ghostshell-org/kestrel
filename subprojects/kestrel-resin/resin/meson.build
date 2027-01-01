gnome = import('gnome')

resin_headers = [
  'resin.h',
  'resinapiresolver.h',
  'resinbacktracer.h',
  'resincontrolflowgraph.h',
  'resincloak.h',
  'resincodeallocator.h',
  'resincodesegment.h',
  'resindarwingrafter.h',
  'resindefs.h',
  'resinelfmodule.h',
  'resinelfmoduleresolver.h',
  'resinevent.h',
  'resineventsink.h',
  'resinexceptor.h',
  'resinunwindbroker.h',
  'resinfunction.h',
  'resinheapapi.h',
  'resininterceptor.h',
  'resininvocationcontext.h',
  'resininvocationlistener.h',
  'resinkernel.h',
  'resinlibc.h',
  'resinmachomodule.h',
  'resinmapper.h',
  'resinmemory.h',
  'resinmemoryaccessmonitor.h',
  'resinmemorymap.h',
  'resinmetalarray.h',
  'resinmetalhash.h',
  'resinmodule.h',
  'resinmoduleapiresolver.h',
  'resinmodulemap.h',
  'resinmoduleregistry.h',
  'resinmoduleresolver.h',
  'resinnativemoduleresolver.h',
  'resinnativeprocessmemory.h',
  'resinpemodule.h',
  'resinprintf.h',
  'resinprocess.h',
  'resinprocessmemory.h',
  'resinreturnaddress.h',
  'resinspinlock.h',
  'resinstalker.h',
  'resinswiftapiresolver.h',
  'resinsymbolutil.h',
  'resinsysinternals.h',
  'resinthreadregistry.h',
  'resintls.h',
  'resincmodule.h',
]

resin_sources = [
  'resin.c',
  'resinapiresolver.c',
  'resinbacktracer.c',
  'resincontrolflowgraph.c',
  'resincloak.c',
  'resincodeallocator.c',
  'resincodesegment.c',
  'resindarwingrafter.c',
  'resinelfmodule.c',
  'resinelfmoduleresolver.c',
  'resinelfwriter.c',
  'resinexceptor.c',
  'resinunwindbroker.c',
  'resineventsink.c',
  'resinheapapi.c',
  'resininterceptor.c',
  'resininvocationcontext.c',
  'resininvocationlistener.c',
  'resinkernel.c',
  'resinleb.c',
  'resinlibc.c',
  'resinmachomodule.c',
  'resinmapper.c',
  'resinmemory.c',
  'resinmemoryaccessmonitor.c',
  'resinmemorymap.c',
  'resinmetalarray.c',
  'resinmetalhash.c',
  'resinmoduleapiresolver.c',
  'resinmodulemap.c',
  'resinprintf.c',
  'resinprocess.c',
  'resinprocessmemory.c',
  'resinthreadregistry.c',
  'resinmodule.c',
  'resinmodulefacade.c',
  'resinmoduleregistry.c',
  'resinmoduleresolver.c',
  'resinnativemoduleresolver.c',
  'resinnativeprocessmemory.c',
  'resinpemodule.c',
  'resinreturnaddress.c',
  'resinspinlock.c',
  'resinstalker.c',
  'resinswiftapiresolver.c',
  'resinsymbolutil.c',
  'arch-x86' / 'resinx86writer.c',
  'arch-x86' / 'resinx86relocator.c',
  'arch-x86' / 'resinx86reader.c',
  'arch-arm' / 'resinarmwriter.c',
  'arch-arm' / 'resinarmrelocator.c',
  'arch-arm' / 'resinthumbwriter.c',
  'arch-arm' / 'resinthumbrelocator.c',
  'arch-arm' / 'resinarmreg.c',
  'arch-arm64' / 'resinarm64writer.c',
  'arch-arm64' / 'resinarm64relocator.c',
  'arch-mips' / 'resinmipswriter.c',
  'arch-mips' / 'resinmipsrelocator.c',
  'resincmodule.c',
]

resin_backend_headers = []

if host_os_family == 'windows'
  resin_backend_headers += [
    'backend-windows' / 'include' / 'resin' / 'resinwindows.h',
    'backend-windows' / 'include' / 'resin' / 'resinwindowsmoduleresolver.h',
    'backend-dbghelp' / 'include' / 'resin' / 'resindbghelp.h',
    'backend-dbghelp' / 'include' / 'resin' / 'resindbghelpbacktracer.h',
  ]
  resin_sources += [
    'backend-windows' / 'resinexceptor-windows.c',
    'backend-windows' / 'resinmemory-windows.c',
    'backend-windows' / 'resinmemoryaccessmonitor-windows.c',
    'backend-windows' / 'resinprocess-windows.c',
    'backend-windows' / 'resinthreadregistry-windows.c',
    'backend-windows' / 'resinmoduleregistry-windows.c',
    'backend-windows' / 'resinmodule-windows.c',
    'backend-windows' / 'resinwindowsmoduleresolver.c',
    'backend-windows' / 'resinpemapper.c',
    'backend-windows' / 'resintls-windows.c',
    'resinstalkercache.c',
    'backend-windows' / 'resinstalkercache-windows.c',
    'backend-dbghelp' / 'resindbghelp.c',
    'backend-dbghelp' / 'resindbghelpbacktracer.c',
    'backend-dbghelp' / 'resinsymbolutil-dbghelp.c',
  ]
  if host_arch in ['x86_64', 'arm64']
    resin_sources += 'backend-windows' / 'resinunwindbroker-windows.c'
  endif
elif host_os_family != 'none'
  resin_sources += [
    'backend-posix' / 'resinmemoryaccessmonitor-posix.c',
  ]
endif

if host_os_family == 'darwin'
  resin_backend_headers += [
    'backend-darwin' / 'include' / 'resin' / 'resindarwin.h',
    'backend-darwin' / 'include' / 'resin' / 'resindarwinbacktracer.h',
    'backend-darwin' / 'include' / 'resin' / 'resindarwinsymbolicator.h',
    'backend-darwin' / 'include' / 'resin' / 'resindarwinmoduleresolver.h',
  ]
  resin_sources += [
    'backend-darwin' / 'resinobjcapiresolver.c',
    'backend-darwin' / 'resinobjcdisposeclasspairmonitor.c',
    'backend-darwin' / 'resindarwinbacktracer.c',
    'backend-darwin' / 'resinsymbolutil-darwin.c',
    'backend-darwin' / 'resindarwinsymbolicator.c',
    'backend-darwin' / 'resinkernel-darwin.c',
    'backend-darwin' / 'resintls-darwin.c',
    'backend-darwin' / 'resinmemory-darwin.c',
    'backend-darwin' / 'resinprocess-darwin.c',
    'backend-darwin' / 'resinthreadregistry-darwin.c',
    'backend-darwin' / 'resinmoduleregistry-darwin.c',
    'backend-darwin' / 'resinmodule-darwin.c',
    'backend-posix' / 'resinexceptor-posix.c',
    'backend-darwin' / 'resinunwindbroker-darwin.c',
    'backend-darwin' / 'resinmachomapper.c',
    'backend-darwin' / 'resindarwinmoduleresolver.c',
    'resinstalkercache.c',
    'resinmachowriter.c',
    'backend-darwin' / 'resinstalkercache-darwin.c',
    'backend-posix' / 'resinstalkercache-posix.c',
  ]
  if have_ptrauth
    resin_sources += 'backend-posix' / 'resinexceptor-arm64e.S'
  endif
  if host_os in ['macos', 'ios', 'tvos']
    if have_jailbreak
      resin_sources += [
        'backend-darwin' / 'resincodesegment-darwin.c',
        'backend-darwin' / 'substratedclient.c',
      ]
    endif
  endif
endif

if host_os_family == 'linux'
  resin_backend_headers += [
    'backend-linux' / 'include' / 'resin' / 'resinlinux.h',
  ]
  resin_sources += [
    'backend-linux' / 'resinmemory-linux.c',
    'backend-posix' / 'resinmemory-posix.c',
    'backend-linux' / 'resinprocess-linux.c',
    'backend-linux' / 'resinthreadregistry-linux.c',
    'backend-linux' / 'resinmoduleregistry-linux.c',
    'backend-linux' / 'resinmodule-linux.c',
    'backend-posix' / 'resintls-posix.c',
    'backend-posix' / 'resinexceptor-posix.c',
    'backend-linux' / 'resinunwindbroker-linux.c',
    'resinstalkercache.c',
    'backend-elf' / 'resinstalkercache-elf.c',
    'backend-posix' / 'resinstalkercache-posix.c',
  ]
  if host_os == 'android'
    resin_backend_headers += [
      'backend-linux' / 'include' / 'resin' / 'resinandroid.h',
    ]
    resin_sources += [
      'backend-linux' / 'resinandroid.c',
    ]
  endif
endif

if host_os_family == 'freebsd'
  resin_backend_headers += [
    'backend-freebsd' / 'include' / 'resin' / 'resinfreebsd.h',
  ]
  resin_sources += [
    'backend-freebsd' / 'resinmemory-freebsd.c',
    'backend-posix' / 'resinmemory-posix.c',
    'backend-freebsd' / 'resinprocess-freebsd.c',
    'backend-freebsd' / 'resinthreadregistry-freebsd.c',
    'backend-freebsd' / 'resinmodule-freebsd.c',
  ]
  if not host_is_prospero
    resin_sources += 'backend-freebsd' / 'resinstatictls-freebsd.c'
  endif
  resin_sources += [
    'backend-posix' / 'resintls-posix.c',
    'backend-posix' / 'resinexceptor-posix.c',
  ]
  if host_is_prospero
    resin_sources += [
      'backend-prospero' / 'resinmemory-prospero.c',
      'backend-prospero' / 'resinprocess-prospero.c',
      'backend-prospero' / 'resinmoduleregistry-prospero.c',
      'backend-prospero' / 'resinmodule-prospero.c',
      'resinstalkercache.c',
      'backend-posix' / 'resinstalkercache-posix.c',
      'backend-prospero' / 'resinstalkercache-prospero.c',
    ]
  else
    resin_sources += [
      'resinstalkercache.c',
      'backend-elf' / 'resinstalkercache-elf.c',
      'backend-posix' / 'resinstalkercache-posix.c',
      'backend-freebsd' / 'resinmoduleregistry-freebsd.c',
    ]
  endif
endif

if host_os_family == 'qnx'
  resin_backend_headers += [
    'backend-qnx' / 'include' / 'resin' / 'resinqnx.h',
  ]
  resin_sources += [
    'backend-qnx' / 'resinprocess-qnx.c',
    'backend-qnx' / 'resinthreadregistry-qnx.c',
    'backend-qnx' / 'resinmoduleregistry-qnx.c',
    'backend-qnx' / 'resinmodule-qnx.c',
    'backend-qnx' / 'resinmemory-qnx.c',
    'backend-posix' / 'resinmemory-posix.c',
    'backend-posix' / 'resintls-posix.c',
    'backend-posix' / 'resinexceptor-posix.c',
    'resinstalkercache.c',
    'backend-elf' / 'resinstalkercache-elf.c',
    'backend-posix' / 'resinstalkercache-posix.c',
  ]
endif

if host_os_family == 'none'
  resin_backend_headers += [
    'backend-barebone' / 'include' / 'resin' / 'resinbarebone.h',
  ]
  resin_sources += [
    'backend-barebone' / 'resinexceptor-barebone.c',
    'backend-barebone' / 'resinmemory-barebone.c',
    'backend-barebone' / 'resinmemoryaccessmonitor-barebone.c',
    'backend-barebone' / 'resinprocess-barebone.c',
    'backend-barebone' / 'resinthreadregistry-barebone.c',
    'backend-barebone' / 'resinmoduleregistry-barebone.c',
    'backend-barebone' / 'resinmodule-barebone.c',
    'backend-barebone' / 'resintls-barebone.c',
    'backend-barebone' / 'resinsymbolutil-barebone.c',
    'resinstalkercache.c',
    'backend-barebone' / 'resinstalkercache-barebone.c',
    'backend-barebone' / 'resinbarebonestream.c',
  ]
endif

if host_executable_format == 'elf'
  resin_sources += [
    'backend-elf' / 'resinelfmapper.c',
    'backend-elf' / 'resinmodule-elf.c',
  ]
  if host_os_family != 'qnx'
    resin_sources += 'backend-elf' / 'resinmoduleregistry-elf.c'
  endif
endif

resin_x86_headers = [
  'arch-x86' / 'resinx86writer.h',
  'arch-x86' / 'resinx86relocator.h',
  'arch-x86' / 'resinx86reader.h',
]
if host_arch in ['x86', 'x86_64']
  resin_x86_headers += [
    'arch-x86' / 'resinx86backtracer.h',
  ]
  resin_sources += [
    'arch-x86' / 'resinx86backtracer.c',
    'backend-x86' / 'resincpucontext-x86.c',
    'backend-x86' / 'resinprocess-x86.c',
    'backend-x86' / 'resininterceptor-x86.c',
    'backend-x86' / 'resinstalker-x86.c',
    'resinexecctxslot.c',
    'resincodestore.c',
    'resinexecblock.c',
    'resincachedblock.c',
    'resinblockrecorder.c',
    'resincacheimage.c',
    'resinstoreimage.c',
    'resincacheimagebuilder.c',
  ]
  if cc.get_argument_syntax() != 'msvc'
    resin_sources += 'backend-x86' / 'resinstalker-x86-glue.S'
  endif
endif

resin_arm_headers = [
  'arch-arm' / 'resinarmwriter.h',
  'arch-arm' / 'resinarmrelocator.h',
  'arch-arm' / 'resinthumbwriter.h',
  'arch-arm' / 'resinthumbrelocator.h',
  'arch-arm' / 'resinarmreg.h',
]
if host_arch == 'arm'
  resin_arm_headers += [
    'arch-arm' / 'resinarmbacktracer.h',
    'arch-arm' / 'resinarmreader.h',
    'arch-arm' / 'resinthumbreader.h',
  ]
  resin_sources += [
    'arch-arm' / 'resinarmbacktracer.c',
    'arch-arm' / 'resinarmreader.c',
    'arch-arm' / 'resinthumbreader.c',
    'backend-arm' / 'resincpucontext-arm.c',
    'backend-arm' / 'resinprocess-arm.c',
    'backend-arm' / 'resininterceptor-arm.c',
    'backend-arm' / 'resinstalker-arm.c',
    'backend-arm' / 'resinstalker-arm-glue.S',
    'resinexecctxslot.c',
    'resincodestore.c',
    'resinexecblock.c',
    'resincachedblock.c',
    'resinblockrecorder.c',
    'resincacheimage.c',
    'resinstoreimage.c',
    'resincacheimagebuilder.c',
  ]
endif

resin_arm64_headers = [
  'arch-arm64' / 'resinarm64writer.h',
  'arch-arm64' / 'resinarm64relocator.h',
]
if host_arch == 'arm64'
  resin_arm64_headers += [
    'arch-arm64' / 'resinarm64backtracer.h',
    'arch-arm64' / 'resinarm64reader.h',
  ]
  resin_sources += [
    'arch-arm64' / 'resinarm64backtracer.c',
    'arch-arm64' / 'resinarm64reader.c',
    'backend-arm64' / 'resincpucontext-arm64.c',
    'backend-arm64' / 'resinprocess-arm64.c',
    'backend-arm64' / 'resininterceptor-arm64.c',
    'backend-arm64' / 'resinstalker-arm64.c',
    'resinexecctxslot.c',
    'resincodestore.c',
    'resinexecblock.c',
    'resincachedblock.c',
    'resinblockrecorder.c',
    'resincacheimage.c',
    'resinstoreimage.c',
    'resincacheimagebuilder.c',
  ]
  if cc.get_argument_syntax() == 'msvc'
    resin_sources += [
      'backend-arm64' / 'resinstalker-arm64-glue.masm',
    ]
  else
    resin_sources += [
      'backend-arm64' / 'resininterceptor-arm64-glue.S',
      'backend-arm64' / 'resinstalker-arm64-glue.S',
    ]
    if cc.get_define('__ARM_FP') != ''
      resin_sources += [
        'backend-arm64' / 'memcpy-advsimd.S',
      ]
    endif
  endif
endif

resin_mips_headers = [
  'arch-mips' / 'resinmipswriter.h',
  'arch-mips' / 'resinmipsrelocator.h',
]
if host_arch in ['mips', 'mips64']
  resin_mips_headers += [
    'arch-mips' / 'resinmipsbacktracer.h',
    'arch-mips' / 'resinmipsreader.h',
  ]
  resin_sources += [
    'arch-mips' / 'resinmipsbacktracer.c',
    'arch-mips' / 'resinmipsreader.c',
    'backend-mips' / 'resincpucontext-mips.c',
    'backend-mips' / 'resinprocess-mips.c',
    'backend-mips' / 'resininterceptor-mips.c',
    'backend-mips' / 'resinstalker-mips.c',
  ]
endif

if libunwind_dep.found()
  resin_backend_headers += [
    'backend-libunwind' / 'include' / 'resin' / 'resinunwbacktracer.h',
  ]
  resin_sources += [
    'backend-libunwind' / 'resinunwbacktracer.c',
  ]
endif

if libdwarf_dep.found()
  resin_sources += [
    'backend-libdwarf' / 'resinsymbolutil-libdwarf.c',
  ]
endif

resin_cmodule_runtime_sources = [
  'runtime' / 'cmodule-libc' / 'inttypes.h',
  'runtime' / 'cmodule-libc' / 'stdint.h',
  'runtime' / 'cmodule-libc' / 'stdio.h',
  'runtime' / 'cmodule-libc' / 'stdlib.h',
  'runtime' / 'cmodule-libc' / 'string.h',
  'runtime' / 'cmodule' / 'glib.h',
  'runtime' / 'cmodule' / 'resin' / 'resindefs.h',
  'runtime' / 'cmodule' / 'resin' / 'resinprocess.h',
  'runtime' / 'cmodule' / 'resin' / 'resinmodule.h',
  'runtime' / 'cmodule' / 'resin' / 'resinmodulemap.h',
  'runtime' / 'cmodule' / 'resin' / 'resinmemory.h',
  'runtime' / 'cmodule' / 'resin' / 'resininterceptor.h',
  'runtime' / 'cmodule' / 'resin' / 'resinstalker.h',
  'runtime' / 'cmodule' / 'resin' / 'resinmetalarray.h',
  'runtime' / 'cmodule' / 'resin' / 'resinmetalhash.h',
  'runtime' / 'cmodule' / 'resin' / 'resinspinlock.h',
  'runtime' / 'cmodule' / 'resin' / 'resintls.h',
  'runtime' / 'cmodule' / 'json-glib' / 'json-glib.h',
]

if libcfabric_dep.found() or libtcc_dep.found()
  cmodule_libc_incdir = meson.current_source_dir() / 'runtime' / 'cmodule-libc'
else
  cmodule_libc_incdir = ''
endif

if libtcc_dep.found()
  if libtcc_dep.type_name() == 'internal'
    libtcc_incdir = meson.project_source_root() / 'subprojects' / 'tinycc' / 'include'
  else
    libtcc_incdir = libtcc_dep.get_variable('libdir') / 'tcc' / 'include'
  endif
else
  libtcc_incdir = ''
endif

resin_cmodule_runtime = custom_target('resin-cmodule-runtime',
  input: resin_cmodule_runtime_sources,
  output: ['resincmodule-runtime.h'],
  command: [
    python,
    files('generate-cmodule-runtime.py'),
    meson.current_build_dir(),
    meson.current_source_dir(),
    meson.project_source_root() / 'resin',
    capstone_dep.get_variable('includedir') / 'capstone',
    cmodule_libc_incdir,
    libtcc_incdir,
    host_arch,
  ],
)

resin_sources += [resin_cmodule_runtime]

install_headers(resin_headers + resin_backend_headers, subdir: install_header_subdir)
install_headers(resin_x86_headers, subdir: install_header_subdir / 'arch-x86')
install_headers(resin_arm_headers, subdir: install_header_subdir / 'arch-arm')
install_headers(resin_arm64_headers, subdir: install_header_subdir / 'arch-arm64')
install_headers(resin_mips_headers, subdir: install_header_subdir / 'arch-mips')

resin_enums = gnome.mkenums('resin-enum-types',
  sources: resin_headers,
  c_template: 'resinenumtypes.c.template',
  h_template: 'resinenumtypes.h.template',
  install_dir: get_option('includedir') / install_header_subdir,
  install_header: true,
)
resin_enum_h = resin_enums[1]
resin_enums_dep = declare_dependency(sources: [resin_enum_h])

resin_public_deps = [glib_dep, gobject_dep, capstone_dep, resin_enums_dep]
resin_internal_deps = [glib_dep, gobject_dep, gio_dep, gio_os_package_dep, json_glib_dep,
  capstone_dep, threads_dep]
if libcfabric_dep.found()
  resin_internal_deps += libcfabric_dep
endif
if libtcc_dep.found()
  resin_internal_deps += libtcc_dep
endif
if ffi_dep.found()
  resin_internal_deps += ffi_dep
endif
if lzma_dep.found()
  resin_internal_deps += lzma_dep
endif

resin = library('kestrel-resin-' + api_version, resin_sources + resin_enums,
  c_args: kestrel_component_cflags,
  include_directories: resin_incdirs,
  link_args: extra_libs_private,
  dependencies: resin_internal_deps + extra_deps,
  install: true,
)

uninstalled_variables = {
  'kestrel_vapidir': meson.project_source_root() / 'vapi',
  'kestrel_dbghelp_prefix': uninstalled_dbghelp_prefix,
  'kestrel_symsrv_prefix': uninstalled_symsrv_prefix,
}

installed_variables = {
  'kestrel_vapidir': get_option('prefix') / get_option('datadir') / 'vala' / 'vapi',
  'kestrel_dbghelp_prefix': dbghelp_prefix,
  'kestrel_symsrv_prefix': symsrv_prefix,
}

resin_dep = declare_dependency(link_with: resin,
  include_directories: resin_incdirs,
  compile_args: extra_cflags,
  link_args: extra_libs_private,
  dependencies: resin_public_deps,
  variables: uninstalled_variables,
)

if gir_scanner.found()
  resin_introspect = executable('resin-introspect', 'resinintrospect.c',
    c_args: kestrel_component_cflags,
    dependencies: [resin_dep, gir_dep],
  )

  gir_args = [
    '--quiet',
    '-DRESIN_GIR_COMPILATION',
    '--program=' + resin_introspect.full_path(),
  ]

  # The scanner runs resin-introspect through --program, and on Debian-derived
  # distros its deb-elf-get-needed wrapper opens that executable eagerly. Only
  # the object files, not the linked executable, would otherwise be on the
  # gir's dependency graph, letting the link race the scan. Feed an empty
  # generated header gated on the executable into the gir sources so the
  # executable is always linked before the scan runs.
  resin_introspect_built = custom_target('resin-introspect-built',
    input: resin_introspect,
    output: 'resin-introspect-built.h',
    command: [python, '-c', 'import sys; open(sys.argv[1], "w").close()',
      '@OUTPUT@'],
  )

  gnome.generate_gir(resin,
    sources: [resin_sources, resin_headers, resin_enum_h, resin_introspect_built],
    namespace: 'Resin',
    nsversion: api_version,
    identifier_prefix: 'Resin',
    symbol_prefix: 'resin',
    export_packages: 'resin',
    includes: ['GLib-2.0', 'GObject-2.0', 'Gio-2.0'],
    header: 'resin/resin.h',
    extra_args: gir_args + extra_gir_args_private,
    dependencies: declare_dependency(objects: resin_introspect.extract_objects()),
    install: true,
  )
endif

pkg = import('pkgconfig')
pkg.generate(resin,
  filebase: 'kestrel-resin-' + api_version,
  name: 'Resin',
  version: kestrel_version,
  description: 'Low-level code instrumentation library',
  requires: ['glib-2.0', 'gobject-2.0', 'gio-2.0', 'capstone'],
  requires_private: [gio_os_package_name, 'json-glib-1.0'] + extra_requires_private,
  subdirs: install_header_basedir,
  extra_cflags: extra_cflags,
  libraries_private: extra_libs_private,
  variables: installed_variables,
  uninstalled_variables: uninstalled_variables,
)

meson.override_dependency('kestrel-resin-' + api_version, resin_dep)

if 'resin' in get_option('devkits')
  subdir('devkit')
endif
