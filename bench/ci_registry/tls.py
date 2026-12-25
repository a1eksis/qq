def suites(c):
    return [
        ("test_tls_native_parity", ["--qq", c.qq, "--qqc", c.qqc]),
    ]
