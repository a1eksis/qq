def suites(c):
    return [
        ("find", c.both),
        ("lsp_refs_workspace", c.sh),
        ("lsp_session", c.sh),
        ("test_cli_bench", c.sh),
        ("test_cli_help", c.both),
        ("test_cli_lint", c.sh),
        ("test_doc_html", c.sh),
        ("test_doctor", c.sh),
        ("test_dx_queries", c.sh),
        ("test_d_trace", c.sh),
        ("test_fmt_source", c.both),
        ("test_move_closure", c.both),
        ("test_introspection", c.sh),
        ("test_lsp_incremental", c.sh),
        ("test_roots", [*c.sh, "--stage0", c.qqc]),
        ("test_stdin_link", c.sh),
    ]
