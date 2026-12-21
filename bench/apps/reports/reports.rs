use std::{collections::HashMap, env, fs};

#[derive(Default)]
struct Report {
    errors: u64,
    total: u64,
    times: Vec<u64>,
}

fn main() {
    let input = fs::read_to_string(env::args().nth(1).unwrap()).unwrap();
    let mut reports = HashMap::<&str, Report>::new();
    for line in input.lines() {
        let mut fields = line.split('\t');
        let route = fields.next().unwrap();
        let mut number = || fields.next().unwrap().parse::<u64>().unwrap();
        let report = reports.entry(route).or_default();
        if number() >= 500 {
            report.errors += 1;
        }
        report.total += number();
        report.times.push(number());
    }

    let mut rows: Vec<_> = reports.into_iter().collect();
    rows.sort_unstable_by_key(|(route, _)| *route);
    for (route, mut report) in rows {
        report.times.sort_unstable();
        let n = report.times.len();
        let percentile = |p: usize| report.times[(n * p - 1) / 100];
        println!(
            "{route}\t{n}\t{}\t{}\t{}\t{}\t{}",
            report.errors,
            report.total,
            percentile(50),
            percentile(95),
            percentile(99)
        );
    }
}
