def suites(c):
    return [("test_rv64_register_descriptors", [*c.sh, "--require-emu"])]
