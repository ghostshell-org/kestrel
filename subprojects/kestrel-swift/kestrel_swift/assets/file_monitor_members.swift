    public convenience init(path: String) {
        Runtime.ensureInitialized()
        self.init(handle: kestrel_file_monitor_new(path))
    }
