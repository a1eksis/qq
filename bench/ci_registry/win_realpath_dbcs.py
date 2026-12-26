def suites(c):
    return [("test_win_realpath_dbcs", [*c.sh, "--allow-no-wine"])]
