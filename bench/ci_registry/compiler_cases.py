def suites(c):
    return [
        ("test_clang_plan", c.sh),
        ("test_coalesce_assign_move", c.pair),
        ("test_coalesce_assign_view", c.pair),
        ("test_effect_guards", c.both),
        ("test_elem_field_close", c.pair),
        ("test_err_payload", [c.qqc, c.qq]),
        ("test_incr_cache", c.both),
        ("test_nonopt_coalesce_assign", c.pair),
        ("test_split_fnptr", c.both),
    ]
