def suites(c):
    return [("test_linux_direct_tcp_ipv6", [
        *c.sh, "--require-ipv6", "--target", "x86_64-linux",
        "--target", "aarch64-linux", "--target", "riscv64-linux",
    ])]
