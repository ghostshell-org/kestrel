[CCode (cheader_filename = "resin/resinfreebsd.h")]
namespace Resin.Freebsd {
	public string query_program_path_for_self () throws Resin.Error;
	public string query_program_path_for_pid (Posix.pid_t pid) throws Resin.Error;
	public void enumerate_ranges (Posix.pid_t pid, Resin.PageProtection prot, Resin.FoundRangeFunc func);
}
