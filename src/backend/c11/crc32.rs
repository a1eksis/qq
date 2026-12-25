use crate::mir::{Inst, Local, MirFn, MirProgram, RuntimeFn};
use std::fmt::Write;

/// Recognizes `std/bytes._crc32_str(crc uint, s str) uint` without adding a new builtin.
pub(crate) fn is_std_bytes_crc32_str(f: &MirFn) -> bool {
    if f.params.len() != 2 || f.fallible || !f.returns_val || f.has_sret {
        return false;
    }
    if f.name != "bytes__crc32_str" && !(f.name.starts_with("std_bytes") && f.name.ends_with("__crc32_str")) {
        return false;
    }
    let (mut u8_, mut u32_, mut u64_) = (false, false, false);
    for inst in f.blocks.iter().flat_map(|b| &b.insts) {
        if let Inst::Runtime { func, .. } = inst {
            match func {
                RuntimeFn::Crc32U8 => u8_ = true,
                RuntimeFn::Crc32U32 => u32_ = true,
                RuntimeFn::Crc32U64 => u64_ = true,
                _ => {}
            }
        }
    }
    u8_ && u32_ && u64_
}

pub(crate) fn has_std_bytes_crc32_str(prog: &MirProgram, live: &[bool]) -> bool {
    prog.fns.iter().enumerate().any(|(i, f)| live[i] && is_std_bytes_crc32_str(f))
}

pub(crate) fn emit_pclmul_helper(s: &mut String) {
    s.push_str(
        "#ifdef QQ_X64_PCLMUL\n\
         #if defined(__PCLMUL__) && defined(__SSSE3__) && defined(__SSE4_1__)\n#define _qq_pclmul_ok() 1\n#else\n\
         static int _qq_pclmul_st=0;\n\
         QQ_COLD static int _qq_pclmul_probe(void){uint32_t a,b,c,d;int ok=1;\
         __asm__(\"cpuid\":\"=a\"(a),\"=b\"(b),\"=c\"(c),\"=d\"(d):\"a\"(0),\"c\"(0));\
         if(a>=1){__asm__(\"cpuid\":\"=a\"(a),\"=b\"(b),\"=c\"(c),\"=d\"(d):\"a\"(1),\"c\"(0));\
         if((c&0x00080202U)==0x00080202U)ok=2;}\
         __atomic_store_n(&_qq_pclmul_st,ok,__ATOMIC_RELAXED);return ok;}\n\
         static inline int _qq_pclmul_ok(void){int s=__atomic_load_n(&_qq_pclmul_st,__ATOMIC_RELAXED);if(QQ_UNLIKELY(!s))s=_qq_pclmul_probe();return s==2;}\n#endif\n\
         __attribute__((target(\"pclmul,ssse3,sse4.1\"))) static uint64_t _qq_crc32_pclmul(uint32_t crc,const uint8_t *p,uint64_t len){",
    );
    s.push_str(super::embedded_runtime(include_str!("../../../selfhost/src/cgen_crc32.qq")));
}

pub(crate) fn emit_pclmul_guard(s: &mut String, crc_reg: Local, str_reg: Local, str_is_ptr: bool) {
    let sp = if str_is_ptr { format!("r{}", str_reg.0) } else { format!("(const uint8_t*)(uintptr_t)r{}", str_reg.0) };
    let _ = writeln!(
        s,
        "#ifdef QQ_X64_PCLMUL\n\
         {{ uint64_t _cl; memcpy(&_cl,{sp}+8,8); if(_qq_pclmul_for(_cl)){{ const uint8_t *_cp; memcpy(&_cp,{sp},8); return _qq_crc32_pclmul((uint32_t)r{},_cp,_cl); }} }}\n\
         #endif",
        crc_reg.0
    );
}
