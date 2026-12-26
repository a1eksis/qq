def suites(c):
    return [("ownership_model", [*c.both, "--targets", "interp-sh", "-j", "1"])]
