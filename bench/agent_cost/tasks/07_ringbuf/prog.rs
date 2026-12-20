const CAP: usize = 256;
const MASK: usize = 255;

struct Ring {
    data: [u32; CAP],
    head: usize,
    tail: usize,
    len: usize,
}

impl Ring {
    fn new() -> Self {
        Self { data: [0; CAP], head: 0, tail: 0, len: 0 }
    }
    fn push(&mut self, v: u32) -> Result<(), ()> {
        if self.len >= CAP { return Err(()); }
        self.data[self.tail] = v;
        self.tail = (self.tail + 1) & MASK;
        self.len += 1;
        Ok(())
    }
    fn pop(&mut self) -> Option<u32> {
        if self.len == 0 { return None; }
        let v = self.data[self.head];
        self.head = (self.head + 1) & MASK;
        self.len -= 1;
        Some(v)
    }
}

fn run_ring(n: u64) -> u64 {
    let mut r = Ring::new();
    let mut acc = 0u64;
    for i in 0..n {
        let v = (i.wrapping_mul(2654435761) & 0xffff_ffff) as u32;
        if r.push(v).is_err() {
            if let Some(x) = r.pop() { acc = acc.wrapping_mul(31) ^ x as u64; }
            let _ = r.push(v);
        }
        if (i & 1) == 1 {
            if let Some(x) = r.pop() { acc = acc.wrapping_mul(31) ^ x as u64; }
        }
    }
    acc ^ r.len as u64
}

fn main() {
    println!("{}", run_ring(1_000_000));
}
