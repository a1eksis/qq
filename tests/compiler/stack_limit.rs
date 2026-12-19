use crate::common::{TempDir, check_dir_json, check_src_json};
use qq::check::CheckOpts;
use std::path::Path;
use std::process::Command;

fn sl_opts(n: u64) -> CheckOpts {
    CheckOpts { stack_limit: Some(n), ..Default::default() }
}

#[test]
fn stack_limit_bounds_cycles_indirect_and_reachability() {
    // Shallow fn (16 + 3*8 = 40 -> 48B) passes 256, fails 32.
    let shallow = "main() uint { a = 1; b = 2; c = 3; a + b + c }\n";
    assert!(check_src_json(shallow, sl_opts(256)).is_empty(), "shallow should pass 256");
    let j = check_src_json(shallow, sl_opts(32));
    assert!(j.contains("E136"), "shallow should fail 32: {j}");

    // Large local array (16 + 2048 = 2064B) fails 1024, passes 4096.
    let big = "main() uint { buf byte[2048]; buf[0] = 7; buf[0] as uint }\n";
    assert!(check_src_json(big, sl_opts(1024)).contains("E136"));
    assert!(check_src_json(big, sl_opts(4096)).is_empty());

    // Call chain a -> b -> c sums all three frames (each 16 + 64 = 80B -> 240B total).
    let chain = "\
c() uint { x byte[64]; x[0] as uint }
b() uint { x byte[64]; c() + (x[0] as uint) }
a() uint { x byte[64]; b() + (x[0] as uint) }
main() uint: a()
";
    let jc = check_src_json(chain, sl_opts(200));
    assert!(jc.contains("E136") && jc.contains("a -> b -> c"), "chain E136: {jc}");
    assert!(check_src_json(chain, sl_opts(512)).is_empty());

    // Direct recursion triggers E136.
    let drec = "r(n uint) uint: if n == 0: 0 else: r(n - 1)\nmain() uint: r(3)\n";
    let jd = check_src_json(drec, sl_opts(65536));
    assert!(jd.contains("E136") && jd.contains("r -> r"), "direct rec: {jd}");

    // Mutual recursion triggers E136.
    let mrec =
        "f(n uint) uint: if n == 0: 0 else: g(n - 1)\ng(n uint) uint: if n == 0: 0 else: f(n - 1)\nmain() uint: f(2)\n";
    let jm = check_src_json(mrec, sl_opts(65536));
    assert!(jm.contains("E136") && jm.contains("f -> g -> f"), "mutual rec: {jm}");

    // Indirect FnPtr call triggers E136.
    let ind = "hi() uint: 1\nmain() uint { p = hi; p() }\n";
    let ji = check_src_json(ind, sl_opts(65536));
    assert!(ji.contains("E136") && ji.contains("indirect"), "indirect fnptr: {ji}");

    // Indirect IfaceCall triggers E136.
    let ifc = "iface I:\n m() uint\nstruct S: x uint\nS.m() uint: x\nrun(i I) uint: i.m()\nmain() uint { s = S{x=1}; run(&s) }\n";
    let jif = check_src_json(ifc, sl_opts(65536));
    assert!(jif.contains("E136") && jif.contains("indirect"), "indirect iface: {jif}");

    // Unreachable recursive & huge fns do NOT trigger E136 when main doesn't call them.
    let dead = "\
huge() uint { b byte[65536]; b[0] as uint }
rec(n uint) uint: if n == 0: 0 else: rec(n - 1)
main() uint: 42
";
    assert!(check_src_json(dead, sl_opts(64)).is_empty(), "unreachable must not trigger E136");

    // Library module (no main): root module fns are checked.
    let lib = "pub_big() uint { b byte[2048]; b[0] as uint }\n";
    assert!(check_src_json(lib, sl_opts(512)).contains("E136"));

    // sha256_block works under --freestanding --stack-limit 4096.
    let sha_fs = "main() uses mem { st word[8]; blk byte[64]; sha256_block(&st[0], &blk[0]) }\n";
    assert!(
        check_src_json(sha_fs, CheckOpts { freestanding: true, stack_limit: Some(4096), ..Default::default() })
            .is_empty()
    );

    // examples/kernel_a64.qq passes --freestanding --stack-limit 4096.
    let dir = TempDir::new("kern_sl");
    let kern = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/kernel_a64.qq");
    let (kok, kj) =
        check_dir_json(&dir, &kern, CheckOpts { freestanding: true, stack_limit: Some(4096), ..Default::default() });
    assert!(kok, "kernel_a64.qq failed: {kj}");

    // CLI rejects missing/invalid --stack-limit with exit code 2.
    let qq = env!("CARGO_BIN_EXE_qq");
    let f = dir.write("ok.qq", "main(): _ = 0\n");
    for bad in [
        vec!["check", "--stack-limit"],
        vec!["check", "--stack-limit", "abc", f.to_str().unwrap()],
        vec!["build", "--stack-limit", "-1", f.to_str().unwrap()],
    ] {
        let out = Command::new(qq).args(&bad).output().expect("run qq");
        assert_eq!(out.status.code(), Some(2), "args={bad:?} stderr={}", String::from_utf8_lossy(&out.stderr));
    }
}
