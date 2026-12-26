def suites(c):
    return [("test_doc_spelling", [*c.sh, "--std", "std"])]
