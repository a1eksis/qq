//! Pure-Rust FIPS 180-4 SHA-256 constants and compression (shared by `c11` and `interp`).

#[rustfmt::skip]
pub const K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

pub fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, &chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g; g = f; f = e; e = d.wrapping_add(t1);
        d = c; c = b; b = a; a = t1.wrapping_add(t2);
    }
    for (dst, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
        *dst = dst.wrapping_add(add);
    }
}

/// Streaming SHA-256 for file trees and length-prefixed input fingerprints.
pub(crate) struct Hasher {
    h: [u32; 8],
    buf: [u8; 64],
    blen: usize,
    total: u64,
}

impl Hasher {
    pub(crate) fn new() -> Self {
        Self { h: [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19], buf: [0; 64], blen: 0, total: 0 }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        let mut i = 0;
        if self.blen > 0 {
            let take = (64 - self.blen).min(data.len());
            self.buf[self.blen..self.blen + take].copy_from_slice(&data[..take]);
            self.blen += take;
            i += take;
            if self.blen == 64 { compress(&mut self.h, &self.buf); self.blen = 0; }
        }
        if i == data.len() { return; }
        let (blocks, tail) = data[i..].as_chunks::<64>();
        for block in blocks { compress(&mut self.h, block); }
        self.buf[..tail.len()].copy_from_slice(tail);
        self.blen = tail.len();
    }

    pub(crate) fn update_u64(&mut self, v: u64) { self.update(&v.to_le_bytes()); }
    pub(crate) fn update_lp(&mut self, s: &[u8]) { self.update_u64(s.len() as u64); self.update(s); }

    pub(crate) fn finish_hex(mut self) -> String {
        let bits = self.total.wrapping_mul(8);
        self.buf[self.blen] = 0x80;
        self.blen += 1;
        if self.blen > 56 { self.buf[self.blen..64].fill(0); compress(&mut self.h, &self.buf); self.blen = 0; }
        self.buf[self.blen..56].fill(0);
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        compress(&mut self.h, &self.buf);
        let mut out = String::with_capacity(64);
        for w in self.h { use std::fmt::Write; let _ = write!(out, "{w:08x}"); }
        out
    }
}

#[inline]
fn sipround(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]); v[1] = v[1].rotate_left(13); v[1] ^= v[0]; v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]); v[3] = v[3].rotate_left(16); v[3] ^= v[2];
    v[0] = v[0].wrapping_add(v[3]); v[3] = v[3].rotate_left(21); v[3] ^= v[0];
    v[2] = v[2].wrapping_add(v[1]); v[1] = v[1].rotate_left(17); v[1] ^= v[2]; v[2] = v[2].rotate_left(32);
}

pub fn siphash13_u64(k0: u64, k1: u64, x: u64) -> u64 {
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573 ^ x,
    ];
    sipround(&mut v);
    v[0] ^= x;
    let b = 0x0800_0000_0000_0000u64;
    v[3] ^= b;
    sipround(&mut v);
    v[0] ^= b;
    v[2] ^= 0xff;
    for _ in 0..3 { sipround(&mut v); }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

pub fn os_random_bytes(dst: &mut [u8]) -> bool {
    if dst.is_empty() { return true; }
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(alg: *mut core::ffi::c_void, buf: *mut u8, len: u32, flags: u32) -> i32;
        }
        for chunk in dst.chunks_mut(0x7fff_ffff) {
            let status = unsafe { BCryptGenRandom(core::ptr::null_mut(), chunk.as_mut_ptr(), chunk.len() as u32, 2) };
            if status != 0 { return false; }
        }
        true
    }
    #[cfg(not(windows))]
    {
        use std::io::Read;
        std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(dst)).is_ok()
    }
}

pub fn process_hash_seed() -> Option<u64> {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};
    static KEY: OnceLock<Option<(u64, u64)>> = OnceLock::new();
    static CTR: AtomicU64 = AtomicU64::new(0);
    let (k0, k1) = (*KEY.get_or_init(|| {
        let mut raw = [0u8; 16];
        if !os_random_bytes(&mut raw) { return None; }
        Some((u64::from_le_bytes(raw[..8].try_into().ok()?), u64::from_le_bytes(raw[8..].try_into().ok()?)))
    }))?;
    let c = CTR.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    let r = siphash13_u64(k0, k1, c);
    Some(if r != 0 { r } else { 1 })
}
