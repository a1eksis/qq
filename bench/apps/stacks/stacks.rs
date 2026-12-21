use std::collections::HashMap;
use std::io::{self, BufWriter, Write};
use std::{env, fs};

fn main() -> io::Result<()> {
    let input = fs::read_to_string(env::args_os().nth(1).unwrap())?;
    let mut own = HashMap::<&str, u64>::new();
    for line in input.lines() {
        let (path, count) = line.rsplit_once(' ').unwrap();
        *own.entry(path).or_default() += count.parse::<u64>().unwrap();
    }

    // Expand each distinct stack once, regardless of how often it was sampled.
    let mut total = own.clone();
    for (&stack, &samples) in &own {
        let mut path = stack;
        while let Some((parent, _)) = path.rsplit_once(';') {
            *total.entry(parent).or_default() += samples;
            path = parent;
        }
    }

    let mut rows: Vec<_> = total.into_iter().collect();
    rows.sort_unstable();
    let mut out = BufWriter::new(io::stdout().lock());
    for (path, samples) in rows {
        let local = own.get(path).copied().unwrap_or_default();
        writeln!(out, "{path}\t{samples}\t{local}")?;
    }
    out.flush()
}
