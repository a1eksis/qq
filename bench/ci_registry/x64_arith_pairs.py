def suites(c):
    return [("test_x64_arith_pairs", [*c.sh, "--stage0", c.qqc])]
