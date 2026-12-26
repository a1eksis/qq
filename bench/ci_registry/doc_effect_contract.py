def suites(c):
    return [("test_doc_effect_contract", [*c.both, "--std", "std"])]
