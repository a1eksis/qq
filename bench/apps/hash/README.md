# qq-hash

This workload walks a directory tree, streams each regular file through SHA-256 and IEEE CRC-32, sorts the relative paths and writes an authenticated binary manifest. It compares 20,000 small files and eight 128 MiB files. The large case reads 1 GiB without buffering whole file contents. Each implementation retains file-path metadata and the output manifest in memory.

Each executable accepts `ROOT OUT WORKERS MODE`. `MODE` is either `--no-fsync` or `--durable`. Both modes use the same executable for each language and produce byte-identical manifests. A symlink supplied as `OUT` is atomically replaced as a directory entry, leaving its referent unchanged. A symlink supplied as `ROOT` is rejected, including when the path has trailing slashes. A directory root can have trailing slashes. `OUT` must name a file. A trailing slash, a final `.` or `..`, or a missing or non-directory parent makes publication fail. Durable mode flushes the staged file before its atomic rename, then flushes the containing directory. The measurement includes process startup, traversal, reads, hashing, output and exit.

The manifest starts with `QHASH001` and a little-endian file count. Each sorted record contains the relative path, file size, SHA-256 digest and CRC-32. A final HMAC-SHA-256 authenticates the preceding bytes with the public benchmark key. `fixtures.py` computes an independent streaming reference and checks every output byte.

qq uses `std/crypto` and `std/bytes`. Go, Zig and Blood use their standard libraries. C calls OpenSSL 3 for SHA-256 and HMAC and uses zlib for CRC-32. Rust forbids unsafe application code and uses `sha2`, `hmac`, `crc32fast`, Rayon and `rustix`. Its dependencies are locked in the benchmark's own Cargo workspace. These implementation differences are recorded with the build commands and tool versions.

## Run

Use Linux x86-64 with Clang, OpenSSL 3, zlib, Go, Rust 2024 and Cargo, Zig 0.17, Blood 0.0.22 and Python's `tiktoken` package installed. The qq row uses this checkout’s compiler and standard library. The runner builds it with `qq build --release bench/apps/hash/hash.qq -o "$work/bin/qq"`. On Linux x86-64 this selects the default `native` target and `-O3` with runtime checks enabled. The runner fetches the locked Rust dependencies before measuring the release build.

```sh
work=$(mktemp -d)
python3 -B bench/apps/hash/run.py prepare "$work"
python3 -B bench/apps/hash/run.py measure "$work" small --workers 1 --cpus 28
python3 -B bench/apps/hash/run.py measure "$work" large --workers 2 --cpus 28,29
python3 -B bench/apps/hash/run.py report "$work"
```

Run `python3 -B bench/apps/hash/test_report.py` to check report validation and publication without building the benchmark.

Preparation builds each executable once and runs edge, small-file, 1 GiB, both-mode, invalid-mode and path controls. The latter check symlink and hard-link replacement, raw parent traversal and trailing slashes on roots and outputs. It records compiler versions and digests, stripped and unstripped sizes, source digests, loaded shared-library digests and `o200k_base` production counts. Counts exclude manifests and the shared Python checks. No implementation has inline tests. The measurement defaults to fourteen rounds using a Williams-14 schedule for seven executables in two modes. Increase `--rounds` in multiples of 14. Every executable and durability mode occupies each position once within a full block, and every directed transition within a round occurs once per block. Transitions across round boundaries are not balanced. The runner pins the process to the requested CPUs and uses `wait4` for per-child peak RSS. It verifies the manifest after every timed sample and records the exact binaries and reference digest. Each sample must stay below 64 MiB peak RSS. The runner checks this after the process exits. The report shows median time, interquartile range and peak RSS for each mode.

The reference pass and one warmup per treatment are intended to leave the input in the page cache. The runner does not measure residency, so these runs do not establish cold-storage throughput. The `--durable` time includes file and directory sync calls. qq also checks that the directory supports sync before staging. Results are specific to the filesystem, device cache policy and measurement host. A successful sync call does not model sudden power loss or prove the storage device's cache behaviour.

Each result has a SHA-256 receipt binding its exact JSON bytes to the prepared host, CPU affinity, compiler and binaries. The reporter opens result paths without following symlinks and rejects fixture content, permission or timestamp changes. Publication errors trigger rollback to the previous pair. If rollback also fails, the writer reports it and leaves any unrestored backup in place. A process crash between the two renames can leave a mismatched pair, which the reporter rejects. Receipts live beside the results and are not signed, so they cannot authenticate against a user who edits both files.

The qq application has no root `trust`, `uses mem` or extern calls. Its file and crypto libraries may use internal trusted primitives. Source, build and executable digests belong to the prepared work directory, so rerun `prepare` after changing the app or compiler.
