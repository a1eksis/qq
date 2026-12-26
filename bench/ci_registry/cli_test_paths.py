def suites(c):
    return [("test_cli_test_paths", (*c.both, "--std", "std"))]
