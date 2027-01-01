[CCode (cheader_filename = "resin/resin-heap.h", gir_namespace = "KestrelResin", gir_version = "1.0")]
namespace Resin {
	public class InstanceTracker : GLib.Object {
		public InstanceTracker ();

		public void begin (Resin.InstanceVTable? vtable = null);
		public void end ();

		public uint peek_total_count (string type_name);
		public GLib.List peek_instances ();
		public void walk_instances (Resin.WalkInstanceFunc func);
	}

	public delegate void WalkInstanceFunc (Resin.InstanceDetails id);

	public struct InstanceVTable {
		void * create_instance;
		void * free_instance;

		void * type_id_to_name;
	}

	public struct InstanceDetails {
		public void * address;
		public uint ref_count;
		public string type_name;
	}

	public class BoundsChecker : GLib.Object {
		public BoundsChecker (Resin.Backtracer? backtracer = null, Resin.BoundsOutputFunc? output = null);

		public uint pool_size { get; set; }
		public uint front_alignment { get; set; }

		public void attach ();
		public void attach_to_apis (Resin.HeapApiList apis);
		public void detach ();
	}

	public delegate void BoundsOutputFunc (string text);
}
