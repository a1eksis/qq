def suites(c):
    return [("test_rv64_byte_load_inline", [*c.sh, "--require-emu"])]
