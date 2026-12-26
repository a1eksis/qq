def suites(c):
    return [("test_x64_local_suffix", [*c.sh, "--stage0", c.qqc])]
