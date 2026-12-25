def suites(c):
    return [
        ("test_neg_zero_truthiness", [*c.both, "--targets", "x86_64-linux", "aarch64-linux", "riscv64-linux"]),
    ]
