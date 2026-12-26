def suites(c):
    return [("test_ffi_header_composition", [*c.sh, "--require-compilers"])]
