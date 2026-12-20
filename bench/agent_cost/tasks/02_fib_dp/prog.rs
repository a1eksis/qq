const MOD: u64 = 1_000_000_007;

fn fib_sum(n: u64) -> u64 {
    let (mut a, mut b, mut total) = (0u64, 1u64, 0u64);
    for _ in 0..n {
        total += a;
        if total >= MOD { total -= MOD; }
        let mut c = a + b;
        if c >= MOD { c -= MOD; }
        a = b;
        b = c;
    }
    total
}

fn main() {
    let mut ans = 0u64;
    for k in 0..10u64 {
        ans = (ans + fib_sum(1_000_000 + k)) % MOD;
    }
    println!("{}", ans);
}
