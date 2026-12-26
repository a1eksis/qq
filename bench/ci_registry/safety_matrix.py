def suites(c):
    return [("safety_matrix", [
        "--both", "--strict", "--qq", c.qqc, "--selfhost", c.qq, "-k", "vec_ref", "-j", "1",
    ])]
