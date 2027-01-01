namespace Kestrel {
#if DARWIN
	public sealed class UnwindSitter : Object, Resin.UnwindSectionsProvider {
		public weak ProcessInvader invader {
			get;
			construct;
		}

		public unowned Resin.MemoryRange? range {
			get { return _range; }
		}

		private Resin.MemoryRange? _range;
		private Resin.UnwindBroker broker;

		public UnwindSitter (ProcessInvader invader) {
			Object (invader: invader);
		}

		construct {
			_range = invader.get_memory_range ();

			broker = Resin.UnwindBroker.obtain ();
			broker.add_sections_provider (this);
		}

		public override void dispose () {
			broker.remove_sections_provider (this);

			base.dispose ();
		}

		public bool fill (Resin.Address address, void * info) {
			_fill_unwind_sections (_range.base_address, _range.base_address + _range.size, info);
			return true;
		}

		public extern static void _fill_unwind_sections (Resin.Address invader_start, Resin.Address invader_end, void * info);
	}
#else
	public sealed class UnwindSitter : Object {
		public weak ProcessInvader invader {
			get;
			construct;
		}

		public UnwindSitter (ProcessInvader invader) {
			Object (invader: invader);
		}
	}
#endif
}
