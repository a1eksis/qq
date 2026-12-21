use std::io::{self, Write};
use std::{env, fs};

// The pending costs lie between the current cost and current + 9.
fn distances(grid: &mut [u8], stride: usize) -> Vec<u32> {
    let mut cost = vec![u32::MAX; grid.len()];
    let mut buckets = [const { Vec::new() }; 10];
    let start = stride + 1;
    cost[start] = 0;
    grid[start] = 0;
    buckets[0].push(start);
    let mut distance = 0;
    let mut pending = 1;
    while pending > 0 {
        let slot = distance % 10;
        while let Some(cell) = buckets[slot].pop() {
            pending -= 1;
            for next in [cell - 1, cell + 1, cell - stride, cell + stride] {
                let weight = grid[next];
                if weight == 0 {
                    continue;
                }
                // Every way into this cell costs the same, so first discovery is final.
                grid[next] = 0;
                let candidate = distance + usize::from(weight);
                cost[next] = candidate as u32;
                buckets[candidate % 10].push(next);
                pending += 1;
            }
        }
        distance += 1;
    }
    cost
}

fn main() -> io::Result<()> {
    let data = fs::read(env::args_os().nth(1).expect("expected a terrain file"))?;
    let width = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
    let height = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    assert!((1..=2048).contains(&width) && (1..=2048).contains(&height));
    assert_eq!(data.len(), 8 + width * height);

    // A blocked border keeps row ends from connecting.
    let stride = width + 2;
    let mut grid = vec![0; stride * (height + 2)];
    for (y, row) in data[8..].chunks_exact(width).enumerate() {
        let dst = (y + 1) * stride + 1;
        grid[dst..dst + width].copy_from_slice(row);
    }
    let cost = distances(&mut grid, stride);
    let mut output = Vec::with_capacity(width * height * 4);
    for y in 0..height {
        let row = (y + 1) * stride + 1;
        for value in &cost[row..row + width] {
            output.extend_from_slice(&value.to_le_bytes());
        }
    }
    io::stdout().lock().write_all(&output)
}
