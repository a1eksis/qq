def suites(c):
    return [("test_rv64_call_relax", (*c.sh, "--require-emu"))]
