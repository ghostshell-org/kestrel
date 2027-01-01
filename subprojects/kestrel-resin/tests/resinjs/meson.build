resinjs_sources = [
  'script.c',
  'kscript.c',
]

resinjs_c_args = []

if cc.get_argument_syntax() == 'msvc'
  resinjs_c_args += '/Gy-'
endif

if cc.has_argument('-mno-outline')
  resinjs_c_args += '-mno-outline'
endif

resin_tests_resinjs = static_library('resin-tests-resinjs', resinjs_sources,
  c_args: resinjs_c_args,
  include_directories: test_incdirs,
  dependencies: [resinjs_dep, resinjs_inspector_dep],
)
