def suites(c):
    return [("test_verify_root_report", [*c.sh, "--std", "std"])]
