def suites(c):
    return [("test_a64_aggregate_locals", [*c.sh, "--stage0", c.qqc])]
