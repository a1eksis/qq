from cases import build_cases

REQUIRED_CASES = {
    "s11_vec_ref_oob", "s11_vec_ref_mut_oob", "vec_ref_const", "vec_ref_growth",
    "vec_ref_mut_pop", "vec_ref_owner", "vec_ref_mut_const_receiver",
    "explicit_record_prefix", "explicit_record_prefix_spacing",
}


def suites(c):
    missing = REQUIRED_CASES - {case.name for case in build_cases()}
    if missing:
        raise ValueError(f"missing strict safety matrix fixtures {sorted(missing)}")
    return [("safety_matrix", [
        "--both", "--strict", "--qq", c.qqc, "--selfhost", c.qq,
        "-k", "vec_ref", "-k", "explicit_record_prefix", "-j", "1",
    ])]
