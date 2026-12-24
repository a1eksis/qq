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
         static int _qq_pclmul_st=0;\n\
         QQ_COLD static int _qq_pclmul_probe(void){uint32_t a,b,c,d;int ok=1;\
         __asm__(\"cpuid\":\"=a\"(a),\"=b\"(b),\"=c\"(c),\"=d\"(d):\"a\"(0),\"c\"(0));\
         if(a>=1){__asm__(\"cpuid\":\"=a\"(a),\"=b\"(b),\"=c\"(c),\"=d\"(d):\"a\"(1),\"c\"(0));\
         if((c&0x00080002U)==0x00080002U)ok=2;}\
         __atomic_store_n(&_qq_pclmul_st,ok,__ATOMIC_RELAXED);return ok;}\n\
         __attribute__((target(\"pclmul,sse4.1\"))) static uint64_t _qq_crc32_pclmul(uint32_t crc,const uint8_t *p,uint64_t len){\
         const __m128i k12=_mm_set_epi64x(0x1c6e41596LL,0x154442bd4LL),\
         k34=_mm_set_epi64x(0x0ccaa009eLL,0x1751997d0LL),\
         k5=_mm_set_epi64x(0,0x163cd6124LL),\
         m32=_mm_set_epi64x(0,0xffffffffLL),\
         mup=_mm_set_epi64x(0x1db710641LL,0x1f7011641LL);\
         __m128i x0=_mm_xor_si128(_mm_loadu_si128((const __m128i*)p),_mm_cvtsi32_si128((int)~crc));\
         __m128i x1=_mm_loadu_si128((const __m128i*)(p+16));\
         __m128i x2=_mm_loadu_si128((const __m128i*)(p+32));\
         __m128i x3=_mm_loadu_si128((const __m128i*)(p+48));\
         p+=64;len-=64;\
         while(len>=64){\
         x0=_mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x0,k12,0x00),_mm_clmulepi64_si128(x0,k12,0x11)),_mm_loadu_si128((const __m128i*)p));\
         x1=_mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x1,k12,0x00),_mm_clmulepi64_si128(x1,k12,0x11)),_mm_loadu_si128((const __m128i*)(p+16)));\
         x2=_mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x2,k12,0x00),_mm_clmulepi64_si128(x2,k12,0x11)),_mm_loadu_si128((const __m128i*)(p+32)));\
         x3=_mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x3,k12,0x00),_mm_clmulepi64_si128(x3,k12,0x11)),_mm_loadu_si128((const __m128i*)(p+48)));\
         p+=64;len-=64;}\
         x1=_mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x0,k34,0x00),_mm_clmulepi64_si128(x0,k34,0x11)),x1);\
         x2=_mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x1,k34,0x00),_mm_clmulepi64_si128(x1,k34,0x11)),x2);\
         x0=_mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x2,k34,0x00),_mm_clmulepi64_si128(x2,k34,0x11)),x3);\
         while(len>=16){\
         x0=_mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x0,k34,0x00),_mm_clmulepi64_si128(x0,k34,0x11)),_mm_loadu_si128((const __m128i*)p));\
         p+=16;len-=16;}\
         x0=_mm_xor_si128(_mm_clmulepi64_si128(x0,k34,0x10),_mm_srli_si128(x0,8));\
         x0=_mm_xor_si128(_mm_clmulepi64_si128(_mm_and_si128(x0,m32),k5,0x00),_mm_srli_si128(x0,4));\
         __m128i t=_mm_clmulepi64_si128(_mm_and_si128(x0,m32),mup,0x00);\
         t=_mm_clmulepi64_si128(_mm_and_si128(t,m32),mup,0x10);\
         uint64_t c=(uint64_t)(uint32_t)_mm_extract_epi32(_mm_xor_si128(x0,t),1);\
         if(len>=8){uint64_t v;memcpy(&v,p,8);c=qq_crc32_u64(c,v);p+=8;len-=8;}\
         if(len>=4){uint32_t v;memcpy(&v,p,4);c=qq_crc32_u32(c,(uint64_t)v);p+=4;len-=4;}\
         while(len--){c=qq_crc32_u8(c,(uint64_t)*p++);}\
         return (c^0xffffffffULL)&0xffffffffULL;}\n\
         #endif\n",
    );
}

pub(crate) fn emit_pclmul_guard(s: &mut String, crc_reg: Local, str_reg: Local, str_is_ptr: bool) {
    let sp = if str_is_ptr { format!("r{}", str_reg.0) } else { format!("(const uint8_t*)(uintptr_t)r{}", str_reg.0) };
    let _ = writeln!(
        s,
        "#ifdef QQ_X64_PCLMUL\n\
         {{ uint64_t _cl; memcpy(&_cl,{sp}+8,8); if(_cl>=64ULL){{ int _cs=__atomic_load_n(&_qq_pclmul_st,__ATOMIC_RELAXED); if(QQ_UNLIKELY(!_cs))_cs=_qq_pclmul_probe(); if(_cs==2){{ const uint8_t *_cp; memcpy(&_cp,{sp},8); return _qq_crc32_pclmul((uint32_t)r{},_cp,_cl); }} }} }}\n\
         #endif",
        crc_reg.0
    );
}
