# Extract links and form fields

## Results

The [HTML catalogue benchmark](https://qq-lang.com/benchmarks/#links) reads a generated file with 8,192 links and 16,384 form controls. The [runner](../apps/README.md) compares five programs on the same input. **qq (direct)** emits machine code without LLVM. **qq (C11+Clang)** builds the same source through Clang. The other three programs use Rust, Go and Python.

Run this from the repository root on Linux (x86-64 or ARM64) or macOS (Apple Silicon) with the self-hosted compiler in `bin/qq`, Clang, Rust 2024, Go 1.24+ and Python 3.9+.

```sh
QQ_BIN="$PWD/bin/qq" python3 -B bench/apps/run.py --target both --only links --runs 10 --json
```

The runner checks decoded JSON against the reference during warmup. It then checks each program’s output byte for byte against its own verified output. Each measured run includes process startup, file input, extraction, JSON output and exit. It excludes compilation and output checks. Source counts cover whole application files, including HTTP code.

## Small page and loopback HTTP

The separate [sample runner](../links.py) uses one qq backend per host. It defaults to `bin/qq` with the direct AArch64 backend on Apple Silicon macOS and `target/release/qqc` with C11 and Clang on other Unix hosts. Set `QQ_BIN` to change the compiler. The backend stays the same.

```sh
python3 bench/links.py
python3 bench/links.py --runs 7 --live
```

The qq app uses the borrowed tag and attribute views in `std/html`, a reusable buffer for decoded text, and `http.get_url` for HTTPS input. The loopback measurement uses `std/http` directly. All four programs use curl for public HTTPS fetches.

Python uses `html.parser`. Go scans tags and uses `encoding/json` and `net/http`. The Rust file includes its own tag scanner, JSON escaping and loopback HTTP over TCP because it uses no external crates.

The default run stays on your machine. It builds the [qq](links.qq), [Rust](links.rs) and [Go](links.go) examples in a temporary directory and runs them alongside [Python](links.py). All four must match [the expected JSON](fixture.json) for [the sample page](fixture.html). The optional `--live` check downloads `https://example.com/` once with curl and sends the same HTML through all four loopback servers. A page with no links or controls gives two empty arrays.

## Check individual GETs

Run `QQ_STD=std ./bin/qq run bench/links/latency.qq -- 50 4096 first 0` for 50 requests with a 4,096-byte body. The arguments are the request count, body size in bytes, connection mode and delay between requests in microseconds. Compare `first` with `eager`, then change the body to 4,097 bytes or the delay to 2,000. The first mode permits a deferred connection on Darwin. Both modes can connect eagerly on other targets.

Each GET uses a fresh loopback connection and a five-second budget. This probe measures the call through receipt of the whole response, then verifies status and every byte. It excludes extraction, pacing and output. It reports the listener port, counts and nearest-rank p50, p95, p99 and maximum in nanoseconds for completed GETs. On a failed GET it reports the partial counts and failed duration and exits nonzero without retrying. Keep failed runs when comparing distributions. The four-language benchmark measures complete batches separately.

## Run one app

```sh
QQ_STD=std ./bin/qq run bench/links/links.qq -- --loopback bench/links/fixture.html
mkdir -p .local
rustc --edition=2021 -O bench/links/links.rs -o .local/links-rs
.local/links-rs --loopback bench/links/fixture.html
go run bench/links/links.go --loopback bench/links/fixture.html
python3 bench/links/links.py --loopback bench/links/fixture.html
```

Each app accepts `[--loopback] [FILE|HTTPS_URL [COUNT]]`. With no arguments it downloads `https://example.com/`. HTTPS uses curl with a 15-second timeout and a 4 MiB limit. A count repeats the work on the same input, writes elapsed nanoseconds to stderr and prints the last JSON result to stdout. Each app fetches a remote source only once.

- `links` includes every `a` or `area` with an `href`, in source order. Each entry has the original URL in `href`, the remaining attributes in `attrs` and the trimmed link text in `text`. Relative URLs and duplicates are preserved.
- `fields` includes `input`, `select`, `textarea` and `button` elements with their tag, attributes and trimmed text. An input's value is in `attrs.value`. A select's text includes all its options. Boolean attributes have an empty string value.

Use static UTF-8 HTML. The samples skip comments and scripts, never execute JavaScript and never follow extracted links. qq, Rust and Go scan a limited subset of HTML. Python uses `html.parser`. Malformed HTML and unusual character references can give different results. Keep in mind that field attributes can contain private data.

## Read the timings

In `bench/links.py`, each parse or HTTP batch runs inside one process. The runner discards one warmup batch and reports the median of the batch averages. Each complete block of four measured rounds puts each language in every position once. Within those rounds, each language follows every other language once. It checks the last JSON result from each batch against the fixture. Object key order and equivalent escape sequences can differ.

- **Parse + JSON** includes extraction and serialization from memory.
- **HTTP + parse + JSON** adds a sequential HTTP/1.1 GET to a server in the same process on an OS-assigned `127.0.0.1` port. Each request opens a fresh TCP connection. The range spans the fastest and slowest batch averages. Requests/s is the reciprocal of the median time.
- **File CLI** includes process startup, reading the sample, extraction, JSON output and exit. File runs use the same order as the batches. **HTTP peak RSS** comes from a separate one-request invocation.

The results describe these programs and libraries on your machine. qq uses `std/http`, Go uses `net/http`, Python uses `http.server` and `http.client`, and Rust implements only the fixed loopback exchange over `std::net`. Build time and public network latency are separate from the table.
