    public var packages: [Package] {
        Package.list(from: kestrel_package_search_result_get_packages(handle)!)
    }
