fn tot(p: f64, q: f64, r: f64) -> f64 {
    let s = p * q;
    let t = s * r;
    s + t
}

fn run(n: u64) -> u64 {
    let mut acc = 0.0;
    for i in 0..n {
        let p = 1.0 + (i % 100) as f64 * 0.25;
        let q = 1.0 + (i % 7) as f64;
        acc += tot(p, q, 0.0625);
    }
    (acc * 64.0) as u64
}

fn main() {
    println!("{}", run(2_000_000));
}
