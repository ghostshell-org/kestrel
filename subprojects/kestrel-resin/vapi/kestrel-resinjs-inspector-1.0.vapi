namespace Resin {
	[CCode (cheader_filename = "resinjs/resininspectorserver.h")]
	public class InspectorServer : GLib.Object {
		public signal void message (string message);

		public uint port {
			get;
			construct;
		}

		public InspectorServer ();
		public InspectorServer.with_port (uint port);

		public bool start () throws Resin.Error;
		public void stop ();

		public void post_message (string message);
	}
}
