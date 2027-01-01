[CCode (cheader_filename = "resin/resindarwin.h")]
namespace Resin.Darwin {
	public bool check_xnu_version (uint major, uint minor, uint micro);

	[CCode (array_length_type = "gsize")]
	public uint8[]? read (Resin.DarwinPort task, Resin.Address address, size_t len);
	public bool write (Resin.DarwinPort task, Resin.Address address, uint8[] bytes);

	public bool cpu_type_from_pid (Posix.pid_t pid, out Resin.CpuType cpu_type);
	public bool query_ptrauth_support (Resin.DarwinPort task, out Resin.PtrauthSupport ptrauth_support);
	public bool query_page_size (Resin.DarwinPort task, out uint page_size);
	public unowned string query_sysroot ();
	public bool query_hardened ();
	public bool query_all_image_infos (Resin.DarwinPort task, out Resin.Darwin.AllImageInfos infos) throws Resin.Error;
	public bool query_mapped_address (Resin.DarwinPort task, Resin.Address address, out Resin.Darwin.MappingDetails details);

	public Resin.Address find_entrypoint (Resin.DarwinPort task);

	public bool modify_thread (Resin.DarwinPort thread, Resin.ModifyThreadFunc func, Resin.ModifyThreadFlags flags = NONE);
	public void enumerate_threads (Resin.DarwinPort task, Resin.FoundThreadFunc func, Resin.ThreadFlags flags = ALL);
	public void enumerate_modules (Resin.DarwinPort task, Resin.FoundModuleFunc func);
	public void enumerate_ranges (Resin.DarwinPort task, Resin.PageProtection prot, Resin.FoundRangeFunc func);

	public struct AllImageInfos {
		int format;

		Resin.Address info_array_address;
		size_t info_array_count;
		size_t info_array_size;

		Resin.Address notification_address;

		bool libsystem_initialized;

		Resin.Address dyld_image_load_address;
	}

	public struct MappingDetails {
		unowned string path;

		uint64 offset;
		uint64 size;
	}

	public class Symbolicator : GLib.Object {
		public Symbolicator.with_path (string path, Resin.CpuType cpu_type) throws Resin.Error;
		public Symbolicator.with_task (Resin.DarwinPort task) throws Resin.Error;

		public bool load () throws Resin.Error;

		public bool details_from_address (Resin.Address address, out Resin.DebugSymbolDetails details);
		public string? name_from_address (Resin.Address address);

		public Resin.Address find_function (string name);
		public Resin.Address[] find_functions_named (string name);
		public Resin.Address[] find_functions_matching (string str);
	}

	[CCode (cname = "mach_task_self")]
	public Resin.DarwinPort mach_task_self ();
	[CCode (cname = "task_for_pid")]
	public Status task_for_pid (Resin.DarwinPort target_tport, int pid, out Resin.DarwinPort task);

	[CCode (cname = "kern_return_t", cprefix = "KERN_", has_type_id = false)]
	public enum Status {
		SUCCESS
	}
}
