def suites(c):
    return [("test_sigs_error_aliases", [*c.sh, "--std", "std"])]
