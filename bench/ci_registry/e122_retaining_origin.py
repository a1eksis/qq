from . import Variant


def suites(c):
    args = ("--both", "--strict", "--qq", c.qqc, "--selfhost", c.qq,
            "-k", "retaining_call_origin_", "-j", "1")
    # The matrix rejects an empty selection and any diagnostic disagreement.
    return [("safety_matrix_retaining_origin", Variant("safety_matrix", args, lambda: None))]
