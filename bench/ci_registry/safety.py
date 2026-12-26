def suites(c):
    return [
        ("fuzz_soundness", [*c.both, "--quick", "--jobs", "2", "--no-minimize", "--json-out", str(c.report)]),
        ("safety_report", [*c.both, "--seed-checks-only"]),
        ("test_array_slice_escape", c.pair),
        ("test_audit_tcb", c.sh),
        ("test_bool_enum_arith", c.pair),
        ("test_closure_indirection", c.pair),
        ("test_cmp_eval_order_soundness", c.pair),
        ("test_global_init_safety", c.pair),
        ("test_lvalue_const_assign", c.pair),
        ("test_method_ptr_getter", c.pair),
        ("test_ptr_field_borrow", c.pair),
        ("test_ptr_minmax_assign", c.pair),
        ("test_return_cleanup", c.both),
        ("test_self_rebind_safety", c.pair),
        ("test_warn_leaks", c.both),
    ]
