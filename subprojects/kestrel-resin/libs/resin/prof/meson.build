resin_prof_headers = [
  'resinbusycyclesampler.h',
  'resincallcountsampler.h',
  'resincyclesampler.h',
  'resinmalloccountsampler.h',
  'resinprofiler.h',
  'resinprofilereport.h',
  'resinsampler.h',
  'resinusertimesampler.h',
  'resinwallclocksampler.h',
]

resin_prof_sources = [
  'resincallcountsampler.c',
  'resinmalloccountsampler.c',
  'resinprofiler.c',
  'resinprofilereport.c',
  'resinsampler.c',
  'resinwallclocksampler.c',
]

host_cpu_is_intel = host_arch in ['x86', 'x86_64']

if host_cpu_is_intel and host_os_family != 'qnx'
  resin_prof_sources += ['resincyclesampler-x86.c']
endif

if host_os_family == 'windows'
  if not host_cpu_is_intel
    resin_prof_sources += 'resincyclesampler-windows.c'
  endif
  resin_prof_sources += 'resinbusycyclesampler-windows.c'
  resin_prof_sources += 'resinusertimesampler-windows.c'
endif

if host_os_family == 'darwin'
  resin_prof_sources += 'resinbusycyclesampler-darwin.c'
  if not host_cpu_is_intel
    resin_prof_sources += 'resincyclesampler-darwin.c'
  endif
  resin_prof_sources += 'resinusertimesampler-darwin.c'
endif

if host_os_family == 'linux'
  resin_prof_sources += 'resinbusycyclesampler-linux.c'
  if not host_cpu_is_intel
    resin_prof_sources += 'resincyclesampler-linux.c'
  endif
  resin_prof_sources += 'resinusertimesampler-linux.c'
endif

if host_os_family == 'freebsd'
  resin_prof_sources += 'resinbusycyclesampler-freebsd.c'
  if not host_cpu_is_intel
    resin_prof_sources += 'resincyclesampler-freebsd.c'
  endif
  resin_prof_sources += 'resinusertimesampler-freebsd.c'
endif

if host_os_family == 'qnx'
  resin_prof_sources += [
    'resinbusycyclesampler-qnx.c',
    'resincyclesampler-qnx.c',
    'resinusertimesampler-qnx.c',
  ]
endif

if host_os_family == 'none'
  resin_prof_sources += [
    'resinbusycyclesampler-barebone.c',
    'resincyclesampler-barebone.c',
    'resinusertimesampler-barebone.c',
  ]
endif

install_headers(resin_prof_headers, subdir: install_header_subdir / 'prof')

resin_prof = library('kestrel-resin-prof-' + api_version, resin_prof_sources,
  c_args: kestrel_component_cflags,
  include_directories: resin_incdirs,
  dependencies: [resin_dep],
  install: true,
)

resin_prof_dep = declare_dependency(link_with: resin_prof)

pkg = import('pkgconfig')
pkg.generate(filebase: 'kestrel-resin-prof-' + api_version,
  name: 'ResinProf',
  version: kestrel_version,
  description: 'Profiling library built on top of Resin',
  requires: ['kestrel-resin-' + api_version],
  subdirs: install_header_basedir,
  libraries: [resin_prof],
)

meson.override_dependency('kestrel-resin-prof-' + api_version, resin_prof_dep)
