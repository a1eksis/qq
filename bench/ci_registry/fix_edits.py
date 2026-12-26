def suites(c):
    return [("fix_edits", [*c.sh, "--stage0", c.qqc])]
