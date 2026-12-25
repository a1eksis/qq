use crate::common::{TempDir, assert_error, check_src_json, compile_src, compile_src_opts, run_all_backends};
use qq::backend::{c11, run_bin_reported};
use qq::check::CheckOpts;
use qq::interp;
use qq::mir::{Inst, TRAP_BOUNDS, TRAP_OOM};
use qq::verify;

#[test]
fn crc32_and_bitops_all_backends() {
    let src = "\
check_crc() uint:
 msg = \"123456789\"
 c1 = 0xffffffff as word
 for i..msg.len:
  c1 = crc32_u8(c1, msg[i])
 r1 = (c1 ^ (0xffffffff as word)) as uint
 c2 = 0xffffffff as word
 c2 = crc32_u32(c2, 0x34333231 as word)
 c2 = crc32_u32(c2, 0x38373635 as word)
 c2 = crc32_u8(c2, '9')
 r2 = (c2 ^ (0xffffffff as word)) as uint
 c3 = 0xffffffff as word
 c3 = crc32_u64(c3, 0x3837363534333231)
 c3 = crc32_u8(c3, '9')
 r3 = (c3 ^ (0xffffffff as word)) as uint
 if r1 != 0xcbf43926: return 1
 if r2 != 0xcbf43926: return 2
 if r3 != 0xcbf43926: return 3
 0

check_bits(z uint, one uint, hi uint, all uint, mix uint, w word) uint:
 if popcnt(z) != 0: return 10
 if popcnt(one) != 1: return 11
 if popcnt(all) != 64: return 12
 if popcnt(mix) != 6: return 13
 if clz(z) != 64: return 14
 if clz(one) != 63: return 15
 if clz(hi) != 0: return 16
 if clz(0x00ff0000) != 40: return 17
 if ctz(z) != 64: return 18
 if ctz(one) != 0: return 19
 if ctz(hi) != 63: return 20
 if ctz(0x00f00000) != 20: return 21
 if (bswap32(w) as uint) != 0x78563412: return 22
 if bswap64(0x0123456789abcdef) != 0xefcdab8967452301: return 23
 0

main() uint:
 e = check_crc()
 if e != 0: return e
 check_bits(0, 1, 0x8000000000000000, 0xffffffffffffffff, 0x80000001000000f0, 0x12345678 as word)
";
    let (_, _, prog) = compile_src(src).expect("compile crc32/bitops");
    run_all_backends("isa_bitops", &prog, 0, None);

    // Also verify C11 at -O2 (hardware CRC32 + GCC/Clang intrinsics under optimization).
    let tmp = TempDir::new("isa_o2");
    let c_src = c11::emit_c(&prog, prog.main_fn, true);
    let c_bin = tmp.0.join("isa_o2");
    c11::compile_c_to_bin(&c_src, &c_bin, "2").expect("c11 -O2");
    let rc = run_bin_reported(&c_bin, &[]).expect("run c11 -O2");
    assert_eq!((rc.trapped, rc.err_tag, rc.value), (None, 0, 0));
}

#[test]
fn sys_random_all_backends() {
    let src = "\
any_nz(b const *byte, lo, hi) bool uses mem:
 for i in lo..hi:
  if b[i] != 0: return true
 false

any_diff(a const *byte, b const *byte, lo, hi) bool uses mem:
 for i in lo..hi:
  if a[i] != b[i]: return true
 false

main() uint uses mem io:
 a byte[300]
 b byte[300]
 if sys_random(&a[0], 0) != 0: return 1
 if sys_random(&a[0], 300) != 0: return 2
 if sys_random(&b[0], 300) != 0: return 3
 if !any_nz(&a[0], 0, 32): return 4
 if !any_nz(&a[0], 256, 300): return 5
 if !any_diff(&a[0], &b[0], 0, 32): return 6
 if !any_diff(&a[0], &b[0], 256, 300): return 7
 0
";
    let (_, _, prog) = compile_src(src).expect("compile sys_random");
    run_all_backends("sys_random", &prog, 0, None);
}

#[test]
fn filesystem_output_types_and_effects() {
    for call in ["file_stat(1, out)", "path_stat(\".\", out)"] {
        for ty in ["*uint", "*uint[2]", "const *uint[3]"] {
            assert_error(&format!("f(out {ty}) int uses io: {call}\n"), "E116");
        }
        let src = format!("main() int uses io:\n a uint[3]\n out = &a\n {call}\n");
        let (_, _, prog) = compile_src(&src).expect("stat takes a writable three-word buffer with io alone");
        assert_eq!(interp::run(&prog, prog.main_fn.unwrap()).trapped, Some(0x24));
    }
    for op in ["pread_fd", "pwrite_fd"] {
        assert_error(&format!("f(p *byte) int uses io: {op}(1,p,1,0)\n"), "E105");
    }
    assert_error("f(p const *byte) int uses io mem: pread_fd(1,p,1,0)\n", "E116");
}

#[test]
fn asm_u32_semantics_and_backends() {
    let src = "\
const NOP word = 0xd503201f
const YIELD word = 0xd503203f
main() uint uses mmio:
 asm_u32(NOP)
 asm_u32(YIELD)
 42
";
    let (_, _, prog) = compile_src(src).expect("compile asm_u32");
    let entry = prog.main_fn.expect("main");

    // Interpreted execution traps and C11 emits #error. Direct targets use bin/qq.
    assert_eq!(interp::run(&prog, entry).trapped, Some(0x1f));
    let c_src = c11::emit_c(&prog, Some(entry), true);
    assert!(c_src.contains("#error \"asm_u32 is unavailable in C11 output\""), "c11 missing #error");

    let j_nc = check_src_json("f(x word) uses mmio: asm_u32(x)\n", CheckOpts::default());
    assert!(j_nc.contains("\"code\":\"E124\""), "non-const: {j_nc}");
    let j_sh = check_src_json("const X = 0xd503201f\nf(X word) uses mmio: asm_u32(X)\n", CheckOpts::default());
    assert!(j_sh.contains("\"code\":\"E124\""), "shadowed local: {j_sh}");
    let j_rng = check_src_json("f() uses mmio: asm_u32(0x100000000)\n", CheckOpts::default());
    assert!(j_rng.contains("\"code\":\"E116\""), "range: {j_rng}");
    let j_eff = check_src_json("f(): asm_u32(0xd503201f)\n", CheckOpts::default());
    assert!(j_eff.contains("\"code\":\"E105\""), "mmio: {j_eff}");
}

#[test]
fn alloc_huge_traps_oom_under_o3() {
    for (tag, src) in [
        ("alloc_huge", "main() uses alloc mem:\n _ = alloc(0xffffffffffffffff)\n"),
        ("realloc_huge", "main() uses alloc mem:\n p = alloc(8)\n _ = realloc(p, 0xffffffffffffffff)\n"),
    ] {
        let (_, _, prog) = compile_src(src).unwrap_or_else(|e| panic!("{tag}: {e}"));
        run_all_backends(tag, &prog, 0, Some(TRAP_OOM));

        let tmp = TempDir::new(&format!("{tag}_o3"));
        let c_src = c11::emit_c(&prog, prog.main_fn, true);
        let c_bin = tmp.0.join("bin");
        c11::compile_c_to_bin(&c_src, &c_bin, "3").expect("c11 -O3");
        let rc = run_bin_reported(&c_bin, &[]).expect("run c11 -O3");
        assert_eq!(rc.trapped, Some(TRAP_OOM), "{tag} c11 -O3 did not trap OOM");
    }
}

#[test]
fn verify_and_mask_elides_bounds() {
    let src = "\
pick(i uint) word:
 w word[16]
 w[i & 15]
";
    let (_, _, mut prog) = compile_src_opts(src, CheckOpts::default(), false, false).expect("compile");
    let (_, bounds, _) = verify::eliminate_proven_traps(&mut prog);
    assert_eq!(bounds, 1, "expected 1 bounds trap elided, got {bounds}");
    qq::mir::optimize(&mut prog);
    let has_bounds = prog
        .fns
        .iter()
        .flat_map(|f| &f.blocks)
        .flat_map(|b| &b.insts)
        .any(|i| matches!(i, Inst::Trap { code } if *code == TRAP_BOUNDS));
    assert!(!has_bounds, "TRAP_BOUNDS remained after verify + optimize:\n{}", prog.dump());
}

#[test]
fn sha256_block_all_backends_and_checks() {
    let src = "\
const IV word[8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
const E_EMPTY word[8] = [0xe3b0c442, 0x98fc1c14, 0x9afbf4c8, 0x996fb924, 0x27ae41e4, 0x649b934c, 0xa495991b, 0x7852b855]
const E_ABC word[8] = [0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223, 0xb00361a3, 0x96177a9c, 0xb410ff61, 0xf20015ad]
const E_2BLK word[8] = [0x248d6a61, 0xd20638b8, 0xe5c02693, 0x0c3e6039, 0xa33ce459, 0x64ff2167, 0xf6ecedd4, 0x19db06c1]
const E_MILL word[8] = [0xcdc76e5c, 0x9914fb92, 0x81a1c7e2, 0x84d73e67, 0xf1809a48, 0xa497200e, 0x046d39cc, 0xc7112cd0]

init_iv(st *word) uses mem:
 for i..8: st[i] = IV[i]

eq_h(a const *word, b const *word) bool uses mem:
 for i..8:
  if a[i] != b[i]: return false
 true

hash_str(s str, off uint, st *word) uses mem:
 init_iv(st)
 raw byte[136]
 n = s.len
 for i..n: raw[off + i] = s[i]
 raw[off + n] = 0x80
 pad = if n < 56: 64 else: 128
 bits = n * 8
 for i..8: raw[off + pad - 1 - i] = ((bits >> (i * 8)) & 0xff) as byte
 sha256_block(st, &raw[off])
 if pad == 128: sha256_block(st, &raw[off + 64])

main() uint uses mem:
 st word[8]
 hash_str(\"\", 0, &st[0])
 if !eq_h(&st[0], E_EMPTY.ptr): return 1
 hash_str(\"abc\", 0, &st[0])
 if !eq_h(&st[0], E_ABC.ptr): return 2
 // Unaligned blk offsets (1 and 3)
 hash_str(\"abc\", 1, &st[0])
 if !eq_h(&st[0], E_ABC.ptr): return 3
 hash_str(\"abc\", 3, &st[0])
 if !eq_h(&st[0], E_ABC.ptr): return 4
 // 2-block NIST vector (56 bytes)
 hash_str(\"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq\", 1, &st[0])
 if !eq_h(&st[0], E_2BLK.ptr): return 5
 // 1,000,000 * 'a' (15,625 blocks of 'a' + 1 pad block)
 init_iv(&st[0])
 abuf byte[67]
 for i..64: abuf[3 + i] = 'a' as byte
 for _i..15625: sha256_block(&st[0], &abuf[3])
 pbuf byte[64]
 pbuf[0] = 0x80
 pbuf[61] = 0x7a
 pbuf[62] = 0x12
 sha256_block(&st[0], &pbuf[0])
 if !eq_h(&st[0], E_MILL.ptr): return 6
 0
";
    let (_, _, prog) = compile_src(src).expect("compile sha256_block");
    let entry = prog.main_fn.expect("main");
    run_all_backends("sha256_block", &prog, 0, None);

    // Keep x86 dispatch headerless. Only the ARM SHA-2 path needs NEON declarations.
    let c_src = c11::emit_c(&prog, Some(entry), true);
    assert!(c_src.contains("#if defined(__ARM_FEATURE_SHA2)\n#include <arm_neon.h>"));
    assert!(c_src.contains("__builtin_ia32_sha256rnds2") && !c_src.contains("immintrin.h"));
    let (_, _, plain) = compile_src("main() uint: 7\n").unwrap();
    let plain_c = c11::emit_c(&plain, plain.main_fn, true);
    assert!(!plain_c.contains("arm_neon.h") && !plain_c.contains("__builtin_ia32_sha256"));

    // Also verify C11 scalar fallback explicitly on both ARM64 and x86-64.
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    {
        let dir = TempDir::new("sha2_scalar");
        let cf = dir.write("sha2.c", &c_src);
        let bf = dir.0.join("sha2_bin");
        let mut cmd = std::process::Command::new("cc");
        cmd.arg("-O2");
        #[cfg(target_arch = "aarch64")]
        cmd.arg("-march=armv8-a+nosha2");
        cmd.args(["-DQQ_SHA256_SCALAR", "-o", bf.to_str().unwrap(), cf.to_str().unwrap()]);
        let st = cmd.status().expect("cc");
        assert!(st.success(), "scalar C11 sha256 compile failed");
        let r = run_bin_reported(&bf, &[]).expect("run scalar");
        assert_eq!((r.trapped, r.value), (None, 0), "scalar C11 sha256 mismatch");
    }

    assert_error("f(st const *word, b const *byte) uses mem: sha256_block(st, b)\n", "E114");
    assert_error("f() { st word[8]; b byte[64]; sha256_block(&st[0], &b[0]) }\n", "E105");
    assert_error("f() uses mem { st word[16]; sha256_block(&st[0], &st[0] as const *byte) }\n", "E132");
    assert_error(
        "bump(p *word) const *byte uses mem { p[0] = 1; p as const *byte }\nf() uses mem { st word[16]; sha256_block(&st[0], bump(&st[0])) }\n",
        "E132",
    );
    assert_error("f() word uses mem { st word[8]; b byte[64]; r = &st[0]; sha256_block(&st[0], &b[0]); *r }\n", "E130");

    // Interpreter traps 0x20 when writing to read-only state buffer.
    let (_, _, pro) = compile_src("main() uses mem { s = \"01234567890123456789012345678901\"; b byte[64]; sha256_block(s.ptr as *word, &b[0]) }\n").unwrap();
    assert_eq!(interp::run(&pro, pro.main_fn.unwrap()).trapped, Some(0x20));

    // Verifier marks `st` aliased/written so subsequent bounds check is NOT elided.
    let (_, _, mut pv) = compile_src("f() uint uses mem { st word[8]; b byte[64]; arr uint[2]; st[0] = 0; sha256_block(&st[0], &b[0]); arr[st[0] as uint] }\n").unwrap();
    let (_, b_el, _) = verify::eliminate_proven_traps(&mut pv);
    assert_eq!(b_el, 0, "sha256_block must invalidate/alias st in verifier");
}

#[test]
fn bytes_crc32_pclmul_and_scalar_fallback() {
    let src = "\
import std/bytes

ref_crc32(data const []byte, init word) word:
 c = (init as uint) ^ 0xffffffff
 for i..data.len:
  c ^= data[i] as uint
  for _..8: c = (c >> 1) ^ (if (c & 1) != 0: 0xedb88320 else: 0)
 ((c ^ 0xffffffff) & 0xffffffff) as word

main() uint:
 buf byte[530]
 for i..530: buf[i] = ((i * 73 + 29) & 255) as byte
 inits word[4] = [0, 0x12345678, 0xffffffff, 0xdeadbeef]
 for off in [0, 1, 7, 15]:
  for ln in [0, 1, 7, 15, 16, 31, 63, 64, 65, 79, 80, 127, 128, 129, 255, 256, 257, 320]:
   sl = buf[off..off + ln]
   init = inits[(off + ln) & 3]
   want = ref_crc32(sl, init)
   if bytes.crc32_bytes(sl, init) != want || bytes.crc32(sl as str, init) != want: return 1
 0
";
    let dir = TempDir::new("bytes_crc32_src");
    let main = dir.write("main.qq", src);
    let (_, checked, _) = qq::cli::load_and_check_opts_std(&[main], CheckOpts::default(), Some(std::path::Path::new("std")))
        .unwrap_or_else(|(sm, d)| panic!("load bytes_crc32: {}", d.render_json(&sm)));
    let mut prog = qq::mir::lower(&checked, false);
    qq::mir::optimize(&mut prog);
    let entry = prog.main_fn.expect("main");
    run_all_backends("bytes_crc32_pclmul", &prog, 0, None);

    let c_src = c11::emit_c(&prog, Some(entry), true);
    assert!(c_src.contains("QQ_X64_PCLMUL") && c_src.contains("_qq_crc32_pclmul"));
    assert!(!c_src.contains("#include <immintrin.h>"), "CRC alone must not pull in every x86 extension");

    #[cfg(target_arch = "x86_64")]
    {
        let dir = TempDir::new("crc32_scalar");
        let cf = dir.write("crc32.c", &c_src);
        let bf = dir.0.join("crc32_bin");
        let st = std::process::Command::new("cc")
            .args(["-O2", "-DQQ_CRC32_SCALAR", "-o", bf.to_str().unwrap(), cf.to_str().unwrap()])
            .status()
            .expect("cc");
        assert!(st.success(), "scalar C11 crc32 compile failed");
        let r = run_bin_reported(&bf, &[]).expect("run scalar crc32");
        assert_eq!((r.trapped, r.value), (None, 0), "scalar C11 crc32 mismatch");
    }
}
