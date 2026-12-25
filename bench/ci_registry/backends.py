def suites(c):
    return [
        ("diff_fuzz", [*c.sh, "--stage0", c.qqc, "--batches", "4", "--jobs", "1", "--all-qemu"]),
        ("test_a64_traps", c.sh),
        ("test_c11_sync", c.both),
        ("test_c11_traps", ["--qq", c.qqc, "--selfhost", c.qq]),
        ("test_fd_width_c11", c.pair),
        ("test_debuginfo", c.sh),
        ("test_linux_slab", c.sh),
        ("test_rv64_traps", [*c.sh, "--proof-dir", str(c.tmp / "rv64_traps")]),
        ("test_signal", ["--qqc", c.qqc, "--selfhost-qq", c.qq]),
        ("test_signal_cgen", ["--selfhost", c.qq]),
        ("test_signal_linux", c.sh),
        ("test_x64_find", ["--stage0", c.qqc, "--candidate-compiler", c.qq]),
        ("test_x64_last_byte", c.sh),
        ("test_x64_simd", c.sh),
        ("test_x64_traps", c.sh),
        ("test_x64_wrapper_inline", c.sh),
    ]
