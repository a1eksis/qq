def suites(c):
    return [("test_ffi_opaque_records", (*c.sh, "--seed", c.qqc, "--sanitize", "--require-cxx"))]
