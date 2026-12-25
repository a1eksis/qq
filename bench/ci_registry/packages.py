def suites(c):
    return [
        ("test_extern_ffi", c.both),
        ("test_extern_pod", [*c.both, "--sanitize"]),
        ("test_pkg_audit_completeness", c.sh),
        ("test_pkg_effects", c.sh),
        ("test_pkg_link", c.sh),
        ("test_pkg_live_path", c.both),
        ("test_pkg_manifest", c.sh),
        ("test_pkg_mvs", c.both),
        ("test_pkg_scope", c.both),
        ("test_pkg_security", c.sh),
        ("test_pkg_unsafe_policy", c.both),
        ("test_pkg_vendor", c.both),
        ("test_pkg_verify_security", c.sh),
        ("test_pkg_workspace", c.sh),
        ("test_sqlite_binding", [*c.sh, "--seed", c.qqc]),
        ("test_stage0_link_args", c.both),
    ]
