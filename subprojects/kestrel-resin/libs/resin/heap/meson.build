resin_heap_headers = [
  'resinallocationblock.h',
  'resinallocationgroup.h',
  'resinallocationtracker.h',
  'resinallocatorprobe.h',
  'resinboundschecker.h',
  'resincobject.h',
  'resincobjecttracker.h',
  'resininstancetracker.h',
  'resinpagepool.h',
  'resinsanitychecker.h',
]

resin_heap_sources = [
  'resinallocationblock.c',
  'resinallocationgroup.c',
  'resinallocationtracker.c',
  'resinallocatorprobe.c',
  'resinboundschecker.c',
  'resincobject.c',
  'resincobjecttracker.c',
  'resininstancetracker.c',
  'resinpagepool.c',
  'resinsanitychecker.c',
]

install_headers(resin_heap_headers, subdir: install_header_subdir / 'heap')

resin_heap = library('kestrel-resin-heap-' + api_version, resin_heap_sources,
  c_args: kestrel_component_cflags,
  include_directories: resin_incdirs,
  dependencies: resin_dep,
  install: true,
)

resin_heap_dep = declare_dependency(link_with: resin_heap)

pkg = import('pkgconfig')
pkg.generate(filebase: 'kestrel-resin-heap-' + api_version,
  name: 'ResinHeap',
  version: kestrel_version,
  description: 'Heap instrumentation library built on top of Resin',
  requires: ['kestrel-resin-' + api_version],
  subdirs: install_header_basedir,
  libraries: [resin_heap],
)

meson.override_dependency('kestrel-resin-heap-' + api_version, resin_heap_dep)
