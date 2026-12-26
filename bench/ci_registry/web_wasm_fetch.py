def suites(c):
    return [
        ("test_web_wasm_fetch", [*c.sh]),
    ]
