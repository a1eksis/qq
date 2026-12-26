def suites(c):
    return [("test_x64_index_loop", [*c.sh, "--stage0", c.qqc])]
