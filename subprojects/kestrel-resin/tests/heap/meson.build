heap_sources = [
  'allocationtracker.c',
  'allocatorprobe.c',
  'allocatorprobex.cxx',
  'boundschecker.c',
  'cobjecttracker.c',
  'instancetracker.c',
  'pagepool.c',
  'sanitychecker.c',
]

resin_tests_heap = static_library('resin-tests-heap', heap_sources,
  include_directories: test_incdirs,
  dependencies: [resin_dep],
)
