def suites(c):
    return [("test_x64_checked_index_reuse", [*c.sh, "--stage0", c.qqc])]
