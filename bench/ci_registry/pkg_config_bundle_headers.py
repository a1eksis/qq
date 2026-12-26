def suites(c):
    return [("test_pkg_config_bundle_headers", [*c.both, "--require-tools"])]
