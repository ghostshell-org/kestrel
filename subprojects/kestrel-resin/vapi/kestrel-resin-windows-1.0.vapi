[CCode (cheader_filename = "resin/resinwindows.h")]
namespace Resin.Windows {
	public Resin.CpuType query_native_cpu_type ();
	public Resin.CpuType cpu_type_from_pid (uint pid) throws Resin.Error;

	public GLib.Bytes bytes_new_from_section (void * section, uint64 offset, size_t size) throws Resin.Error;

	[CCode (cheader_filename = "resin/resindbghelp.h", cname = "resin_dbghelp_impl_use_modules")]
	public void use_dbghelp_modules (void * dbghelp, void * symsrv);

	public class ModuleResolver : GLib.Object, Resin.ModuleResolver {
		public ModuleResolver (void * process);
	}
}
