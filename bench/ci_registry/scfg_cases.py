def suites(c):
    return [
        ("test_scfg_coalesce_assign", c.pair),
        ("test_scfg_erased", c.pair),
        ("test_scfg_erased_calls", c.pair),
        ("test_scfg_globals", c.pair),
        ("test_scfg_iter_moves", c.pair),
        ("test_scfg_match_moves", c.pair),
        ("test_scfg_owned_captures", c.pair),
        ("test_scfg_receiver_global", c.pair),
    ]
