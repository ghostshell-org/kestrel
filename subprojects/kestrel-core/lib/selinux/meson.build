kestrel_selinux_incdir = include_directories('.')

kestrel_selinux_h = files('kestrel-selinux.h')
install_headers(kestrel_selinux_h, subdir: 'kestrel-' + api_version)

kestrel_selinux = static_library('kestrel-selinux', 'patch.c',
  c_args: kestrel_component_cflags,
  dependencies: [glib_dep, gio_dep, libselinux_dep, libsepol_dep],
)

kestrel_selinux_dep = declare_dependency(
  include_directories: kestrel_selinux_incdir,
  link_with: kestrel_selinux,
)

kestrel_selinux_vala_args = ['--pkg=libselinux']
