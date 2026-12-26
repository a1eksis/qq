def suites(c):
    return [("test_tcp_connect", [*c.both, "--require-ipv6"])]
