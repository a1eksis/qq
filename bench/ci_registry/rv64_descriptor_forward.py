def suites(c):
    return [("test_rv64_descriptor_forward", [*c.sh, "--require-emu"])]
