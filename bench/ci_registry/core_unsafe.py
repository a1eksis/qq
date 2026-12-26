import shutil


def suites(c):
    rows = [("test_core_unsafe", c.both)]
    if shutil.which("cbmc") and shutil.which("z3"):
        rows.append(("check_core_slots", c.both))
    return rows
