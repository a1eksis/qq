def suites(c):
    return [("test_doc_error_contract", [*c.sh, "--std", "std"])]
