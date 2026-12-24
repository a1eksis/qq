# qq-data

Each program reads a small TOML policy, streams a CSV file and an NDJSON file, counts malformed records, filters the valid ones and groups the matches by service. It writes a JSON report followed by an HTML table. The default workload has seven million requests split evenly between the two streams, about 547 MiB together. The input is synthetic.

## Run

Start in the repository root on Linux x86-64 with Python 3.11+, Clang, GNU strip and the self-hosted compiler. Pass `--qq path/to/qq` to `check` or `prepare` to override `bin/qq`. The runner uses this checkout's `std/`.

```sh
python3 -B bench/apps/data/run.py check
```

This builds both qq backends and runs the shared controls. A bad policy or header must give a nonzero exit with empty stdout. Success requires the exact reference bytes. The checks cover policy types, UTF-8, quoting, missing fields, overflow, an unterminated last line, oversized records and recovery.

For the six-way comparison, also install LLD, static glibc, taskset, Node with `js-tiktoken`, Rust 2024 with Cargo, Go 1.23+ and Blood. Set `QQ_TIKTOKEN_PATH` to the package directory if it is outside the repository's `node_modules`. The pilot was tested with Clang 18, Rust 1.100.1, Go 1.27.5 and Blood 0.0.22 (22a8a91f).

```sh
work=$(mktemp -d)
python3 -B bench/apps/data/run.py prepare "$work"
python3 -B bench/apps/data/run.py measure "$work" --cpu 0
```

Choose a CPU in your affinity mask and keep that core and its siblings idle. Preparation requires an empty directory. It fetches the locked Rust and Go dependencies and verifies the six C dependency files against SHA-256 digests in [build.py](build.py). To reuse those C sources, pass `--cdeps DIR` with the three pairs of `.c` and `.h` files. All downloaded comparison libraries stay outside the qq project.

For a quick rehearsal, add `--rows 20000 --services 512 --seed 17` to `prepare`. Only runs with at least 500 MiB of CSV and NDJSON count as full size. The generator accepts up to ten million rows and 65,536 services. The default seed is 139 and the service pool has 4,096 sparse IDs.

## Data contract

The command line is `PROGRAM keyed POLICY.toml REQUESTS.csv EVENTS.ndjson`. The policy is a UTF-8 root table of at most 4,096 bytes with exactly these five keys, in any order. Use one assignment per line, literal strings of 1 to 128 UTF-8 bytes, ordinary unsigned decimal integers and a boolean. Empty lines and whole-line comments are allowed. The benchmark uses this subset of TOML.

```toml
title = 'Traffic <west> & "east" 東京'
region = 'eu'
min_status = 500
slow_ms = 750
include_slow = true
```

The CSV header is `service,region,status,latency_ms,bytes,note`. Fields can be double quoted with doubled quotes inside. NDJSON objects use the same six unique, plain field names in any order. Strings can contain escaped quotes and backslashes. The generated input uses UTF-8 directly.

| Field | Valid values |
| --- | --- |
| `service` | 1 to 1,000,000,000 |
| `region` | 1 to 32 UTF-8 bytes |
| `status` and `min_status` | 100 to 599 |
| `latency_ms` and `slow_ms` | 0 to 86,400,000 |
| `bytes` | 0 to 1,000,000,000 |
| `note` | 0 to 256 UTF-8 bytes |

Each record occupies one physical line of at most 8,192 bytes, excluding LF or CRLF. The last terminator is optional. Text values exclude C0 controls. Numeric fields use decimal digits, with leading zeroes allowed in CSV. JSON numbers must be integers. A malformed row counts once, even across input buffers. Validate all fields before filtering.

Select rows in the configured region with status at least `min_status` or, when `include_slow` is true, latency at least `slow_ms`. Keep the first selected note for each numeric service ID, count hits, sum bytes and take the largest latency. Sort groups by ascending numeric ID after reading both files.

Success writes compact JSON, LF, an HTML table and LF. The first line gives the title, total input rows, invalid rows, selected rows and service summaries. The second uses the title as a caption and escapes ampersands, angle brackets and both quotes in text. [fixtures.py](fixtures.py) reads the generated files independently with Python's TOML, CSV and JSON libraries and renders both lines.

## Comparison

| Program | Parsers | Service index |
| --- | --- | --- |
| qq direct and qq C11 + Clang | `std/toml`, `std/csv`, `std/json` | `std/owned_map` with an eight-byte key |
| C17 | tomlc17, local CSV reader, yyjson | Linear probing and the SipHash reference implementation |
| Rust | toml, csv-core, serde_json | `HashMap<u64, usize>` with `RandomState` |
| Go | go-toml/v2, local CSV reader, segmentio/encoding/json | Linear probing and fixed-width SipHash |
| Blood | Local policy and CSV readers, std.json | `SecureMap<u64, ()>` |

All six use randomly keyed SipHash-1-3 over a little-endian 64-bit service ID and comparison sorting. The table layouts and sort implementations differ. Space grows with the number of selected services. Each program reads in 64 KiB blocks and writes buffered output.

Preparation records one clean release build per executable with dependency compilation included. Downloads, independent verification and stripping are outside the timer. Rust uses a fresh target directory, Go a fresh build cache and Blood a fresh database. OS caches can be warm. Size is the stripped executable alone, excluding shared libraries. The direct executable already has no symbols. A separate `--verify-output` build must match its SHA-256. Both qq rows come from [data.qq](data.qq). The runner also checks canonical formatting, dead code, leak warnings and the safety report. Library trust sites and unresolved obligations remain visible in the results.

Measurement uses one warmup per program followed by 12 interleaved rounds. Each block of six balances position and within-round predecessors. Use `--rounds` for more complete blocks. Programs run on one pinned CPU with `GOMAXPROCS=1` and warm filesystem caches. [sample.c](sample.c) starts a fresh child and measures elapsed time from fork through exit, including input and output. Linux `wait4` reports the child's peak RSS in KiB independently of the Python driver's heap. The kernel rounds these values. A sample at or above 64 MiB fails. A zero reading is unavailable and disqualifies a full-size result.

The runner compares every output byte for warmups and measured runs. It verifies source, executable, launcher, input and reference hashes before and after timing. `results.json` records individual samples in execution order, median, inclusive quartiles, IQR, maximum reported RSS, build commands, versions, base revision and per-file hashes. To repeat a measurement, choose a fresh `--json PATH`.

`prod_o200k` counts complete application files including comments, excluding manifests, libraries and harness code. `qq_pretty_prod_o200k` counts the same source after `qq fmt --pretty`. The programs share one external control suite, so language-specific `test_o200k` is zero for each. `shared_fixture_o200k` counts the generator, reference and fixtures once.
