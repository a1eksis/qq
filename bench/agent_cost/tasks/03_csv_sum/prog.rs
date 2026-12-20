const DATA: &str = "101,east,420,ok\n102,west,150,skip\n103,north,bad,ok\n104,south,890,ok\n105,east,305,ok\n106,west,75,err\n107,north,1250,ok\n108,south,,ok\n109,east,640,ok\n110,west,95,ok\n";

fn parse_csv(src: &str) -> (u64, u64) {
    let (mut sum, mut ok) = (0u64, 0u64);
    for line in src.lines() {
        let mut it = line.split(',');
        let _ = it.next();
        let _ = it.next();
        let (Some(amt), Some(status)) = (it.next(), it.next()) else { continue };
        if status == "ok" {
            if let Ok(v) = amt.parse::<u64>() {
                sum += v;
                ok += 1;
            }
        }
    }
    (sum, ok)
}

fn main() {
    let (mut total, mut count) = (0u64, 0u64);
    for _ in 0..40_000 {
        let (s, ok) = parse_csv(DATA);
        total += s;
        count += ok;
    }
    println!("{}", total * 1000 + count);
}
