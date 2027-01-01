internal import KestrelCore

public var kestrelVersion: String {
    String(cString: kestrel_version_string())
}
