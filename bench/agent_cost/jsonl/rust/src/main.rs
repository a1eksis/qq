use serde::Deserialize;
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader};

#[derive(Deserialize)]
struct Record {
    ok: bool,
    cost: u64,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let file = File::open(env::args_os().nth(1).unwrap())?;
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let (mut sum, mut count) = (0u64, 0u64);

    while reader.read_until(b'\n', &mut line)? != 0 {
        let record: Record = serde_json::from_slice(&line)?;
        if record.ok {
            sum += record.cost;
            count += 1;
        }
        line.clear();
    }

    println!("{sum} {count}");
    Ok(())
}
