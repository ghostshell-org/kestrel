resinpp_headers = [
  'resinpp.hpp',
]

resinpp_sources = [
  'backtracer.cpp',
  'interceptor.cpp',
  'invocationlistener.cpp',
  'profiler.cpp',
  'returnaddress.cpp',
  'runtime.cpp',
  'sampler.cpp',
  'sanitychecker.cpp',
  'symbolutil.cpp',
]

extra_link_args = []
extra_link_depends = []
if host_os_family == 'darwin'
  symlist = 'resinpp.symbols'
  extra_link_args += ['-Wl,-exported_symbols_list,' + (meson.current_source_dir() / symlist)]
  extra_link_depends += [symlist]
elif host_os_family != 'windows'
  symscript = 'resinpp.version'
  extra_link_args += ['-Wl,--version-script,' + (meson.current_source_dir() / symscript)]
  extra_link_depends += [symscript]
endif

install_headers(resinpp_headers, subdir: install_header_basedir / 'resinpp')

resinpp = shared_library('kestrel-resinpp-' + api_version, resinpp_sources,
  c_args: kestrel_component_cflags,
  override_options: [
    'cpp_std=c++14',
    'cpp_eh=default',
    'cpp_rtti=false',
  ],
  link_args: extra_link_args,
  link_depends: extra_link_depends,
  vs_module_defs: 'resinpp.def',
  dependencies: [resin_dep, resin_heap_dep, resin_prof_dep],
  install: true,
)

resinpp_dep = declare_dependency(link_with: resinpp,
  include_directories: include_directories('.'),
)

pkg = import('pkgconfig')
pkg.generate(filebase: 'kestrel-resinpp-' + api_version,
  name: 'Resin++',
  version: kestrel_version,
  description: 'Resin C++ bindings',
  requires_private: ['kestrel-resin-' + api_version],
  subdirs: install_header_basedir,
  libraries: [resinpp],
)
