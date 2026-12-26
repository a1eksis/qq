def suites(c):
    return [("test_x64_literal_iter", [*c.sh, "--stage0", c.qqc])]
