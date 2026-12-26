def suites(c):
    return [("test_riscv_memzero", [*c.sh, "--require-emu"])]
