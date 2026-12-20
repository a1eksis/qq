fn make_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    for i in 0..256 {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        t[i] = c;
    }
    t
}

fn main() {
    let table = make_table();
    let mut buf = [0u8; 4096];
    for i in 0..4096 {
        buf[i] = ((i * 37 + 17) & 255) as u8;
    }
    let mut c = 0xffff_ffffu32;
    for _ in 0..1024 {
        for &b in &buf {
            c = table[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
        }
    }
    println!("{}", c ^ 0xffff_ffff);
}
