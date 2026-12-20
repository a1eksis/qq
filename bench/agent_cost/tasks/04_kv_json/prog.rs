const DATA: &str = "{\"id\":1,\"kind\":\"job\",\"cost\":175,\"ok\":true}\n{\"id\":2,\"kind\":\"job\",\"cost\":400,\"ok\":false}\n{\"ok\":true,\"id\":3,\"cost\":250,\"kind\":\"io\"}\n{\"id\":4,\"cost\":90,\"kind\":\"net\",\"ok\":true}\n{\"id\":5,\"kind\":\"job\",\"ok\":false,\"cost\":999}\n{\"kind\":\"cpu\",\"cost\":610,\"ok\":true,\"id\":6}\n{\"id\":7,\"kind\":\"job\",\"cost\":0,\"ok\":true}\n{\"ok\":true,\"cost\":315,\"id\":8,\"kind\":\"db\"}\n";

fn extract(src: &str) -> (u64, u64) {
    let (mut sum, mut hits) = (0u64, 0u64);
    for line in src.lines() {
        let b = line.as_bytes();
        let (mut cost, mut ok, mut j) = (0u64, false, 0usize);
        while j < b.len() {
            if b[j] != b'"' { j += 1; continue; }
            j += 1;
            let k0 = j;
            while j < b.len() && b[j] != b'"' { j += 1; }
            let key = &b[k0..j];
            if j < b.len() { j += 1; }
            while j < b.len() && b[j] != b':' { j += 1; }
            if j < b.len() { j += 1; }
            if j < b.len() && b[j] == b'"' {
                j += 1;
                while j < b.len() && b[j] != b'"' { j += 1; }
                if j < b.len() { j += 1; }
            } else if key == b"cost" {
                let mut v = 0u64;
                while j < b.len() && b[j].is_ascii_digit() {
                    v = v * 10 + (b[j] - b'0') as u64;
                    j += 1;
                }
                cost = v;
            } else if key == b"ok" {
                ok = b[j..].starts_with(b"true");
                while j < b.len() && b[j] != b',' && b[j] != b'}' { j += 1; }
            } else {
                while j < b.len() && b[j] != b',' && b[j] != b'}' { j += 1; }
            }
        }
        if ok { sum += cost; hits += 1; }
    }
    (sum, hits)
}

fn main() {
    let (mut total, mut hits) = (0u64, 0u64);
    for _ in 0..40_000 {
        let (s, h) = extract(DATA);
        total += s;
        hits += h;
    }
    println!("{}", total * 1000 + hits);
}
