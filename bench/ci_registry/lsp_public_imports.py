def suites(c):
    return [
        ("test_lsp_reexports", c.sh),
        ("test_lsp_partial_completion", c.sh),
    ]
