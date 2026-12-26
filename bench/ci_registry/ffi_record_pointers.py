def suites(c):
    return [("test_ffi_record_pointers", [*c.sh, "--seed", c.qqc])]
