def suites(c):
    return [("test_x64_record_stride", [*c.sh, "--stage0", c.qqc])]
