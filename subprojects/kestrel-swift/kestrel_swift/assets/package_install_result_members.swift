    public var packages: [Package] {
        Package.list(from: kestrel_package_install_result_get_packages(handle)!)
    }
