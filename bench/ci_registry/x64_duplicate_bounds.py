def suites(c):
    return [("test_x64_duplicate_bounds", [*c.sh, "--stage0", c.qqc])]
