[CCode (cheader_filename = "resin/resinlinux.h")]
namespace Resin.Linux {
	public Resin.CpuType cpu_type_from_file (string path) throws Resin.Error;
	public Resin.CpuType cpu_type_from_pid (Posix.pid_t pid) throws Resin.Error;
	public void enumerate_ranges (Posix.pid_t pid, Resin.PageProtection prot, Resin.FoundRangeFunc func);
}
