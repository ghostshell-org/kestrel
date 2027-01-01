resinpp_sources = [
  'backtracer.cxx',
  'interceptor.cxx',
]

resin_tests_resinpp = static_library('resin-tests-resinpp', resinpp_sources,
  override_options: [
    'cpp_std=c++14',
    'cpp_eh=default',
    'cpp_rtti=false',
  ],
  include_directories: test_incdirs,
  dependencies: [resinpp_dep, resin_dep],
)
