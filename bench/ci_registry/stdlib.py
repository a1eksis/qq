from . import DIGEST_TARGETS


def suites(c):
    return [
        ("crypto_oracle", [*c.both, "--targets", DIGEST_TARGETS]),
        ("fuzz_tier3_parsers", [*c.sh, "--quick", "--fail-on-findings", "--jobs", "2"]),
        ("fuzz_wave2b_proto", [*c.sh, "--quick", "--fail-on-findings"]),
        ("test_cond_wait_timeout", c.both),
        ("test_dir_limits", c.sh),
        ("test_fs_at_setgid", c.both),
        ("test_fs_exec_modes", [*c.sh, "--targets", "native,x86_64-linux,interp,wasm32,aarch64-linux,riscv64-linux"]),
        ("test_fs_traversal", c.both),
        ("test_kv_recovery", c.sh),
        ("test_poll_fds", c.both),
        ("test_process_capture", c.sh),
        ("test_reactor", [*c.sh, "--stage0-native-qqc", c.qqc,
                          "--targets", "x86_64-linux", "aarch64-linux", "riscv64-linux"]),
        ("test_sigpipe", [*c.both, "--targets", "native,x86_64-linux,aarch64-linux,riscv64-linux"]),
        ("test_sys_stdlib", c.sh),
        ("test_tls_webpki", [*c.sh, "--target", "x86_64-linux"]),
    ]
