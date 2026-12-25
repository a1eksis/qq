def suites(c):
    return [
        ("test_gzip_streaming_stage0", ["--qqc", c.qqc]),
    ]
