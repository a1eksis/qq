"""Check exits and traps in direct return operands on both compilers."""


def suites(c):
    return [("test_diverging_return", c.both)]
