def suites(c):
    return [("test_direct_arith_pairs", [*c.sh, "--stage0", c.qqc])]
