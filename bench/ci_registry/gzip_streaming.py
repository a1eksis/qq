def suites(c):
    return [
        ("test_gzip_streaming_stage0", ["--qq", c.qq, "--qqc", c.qqc]),
    ]
