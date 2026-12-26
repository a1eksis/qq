def suites(c):
    return [("test_rv64_small_sret", [*c.sh, "--require-emu"])]
