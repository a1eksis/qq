def suites(c):
    return [("test_mir_abi", [*c.sh, "--require-execution"]), ("test_mir_wasm", c.sh)]
