use std::env;

const LOGS: &str = "2026-12-20 INFO boot ok\n2026-12-20 WARN cache miss key=42\n2026-12-20 ERROR disk full dev=0\n2026-12-20 INFO req path=/v1 ms=3\n2026-12-20 WARN slow query ms=410\n2026-12-20 ERROR timeout peer=10\n2026-12-20 INFO gc skipped\n2026-12-20 WARN retry count=2\n2026-12-20 INFO shutdown clean\n2026-12-20 ERROR auth denied user=7\n";

fn filter_logs(src: &str, needle: &str) -> (u64, u64) {
    let (mut lines, mut chars) = (0u64, 0u64);
    for line in src.lines() {
        if line.contains(needle) {
            lines += 1;
            chars += line.len() as u64;
        }
    }
    (lines, chars)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let needle = args.get(1).map(String::as_str).unwrap_or("WARN");
    let reps: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(25_000);
    let (mut tl, mut tc) = (0u64, 0u64);
    for _ in 0..reps {
        let (l, c) = filter_logs(LOGS, needle);
        tl += l;
        tc += c;
    }
    println!("{}", tl * 100_000 + tc);
}
