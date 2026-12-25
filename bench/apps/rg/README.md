# qq-rg

Each program walks a directory tree in parallel, opens the files, searches their contents and writes the number of matching lines per file. The runner checks every result against an independent Python byte search. It times the walk, pattern compilation, reads, matching and output together.

## Run

Start in the repository root on Linux x86-64 with the self-hosted compiler, Python 3.11+, Clang and GNU strip. The runner builds the search program with `qq build --release` and runs the shared controls.

```sh
python3 -B bench/apps/rg/run.py check
```

For the full comparison, install LLD, static glibc, PCRE2 with its 8-bit development header and JIT, util-linux, Node with `js-tiktoken`, Rust 2024 with Cargo, Go, Zig, Blood and ripgrep. This pilot used Clang 18, Rust 1.100.1, Go 1.22.2, Zig 0.17.1, Blood 0.0.22 and ripgrep 16.0.0. Set `QQ_TIKTOKEN_PATH` to the installed package directory if needed. Use `--qq /path/to/qq` on `check` or `prepare` to select the compiler. Both use this checkout's `std/`.

Choose an empty work directory with a few GiB free. Preparation downloads the [Linux 6.12 source archive](https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.tar.xz) and checks its SHA-256 before extracting regular files. Use `--archive /path/to/linux-6.12.tar.xz` for a local copy and `--pcre2-header /path/to/pcre2.h` for a nonstandard include path. Cargo and Blood resolve locked dependencies before timing builds.

```sh
work=$(mktemp -d)
python3 -B bench/apps/rg/run.py prepare "$work"
python3 -B bench/apps/rg/run.py measure "$work" --cpus 0,2,4,6
python3 -B bench/apps/rg/run.py report "$work"
```

Choose one logical CPU per physical core with `lscpu -e=CPU,CORE`. Each invocation gets the listed CPUs and the same worker count. The driver pins the Python output reader to the same cores, so buffering and pipe traffic can affect the result. Use a separate work directory for a different thread count. Measurement can take tens of minutes. To split it up, select `--tier byte` or `--tier repo`, `--query literal`, `--query regex` or `--query rare`, and `--cache cold` or `--cache warm`. For example, `--tier byte --query literal --cache cold --batch 8` adds up to eight rounds. Repeat the command to resume. A final unfiltered run fills any gaps. Run one driver at a time in the work directory.

## Workload

The tree contains C, C++, Rust, assembly, Python, Go, device tree and reStructuredText files. The projection excludes hidden paths, links, NUL bytes, UTF-8 BOMs and line breaks in paths. The two ignore files and an empty `.git` directory come from the fixture. The table gives source bytes before filesystem rounding.

| Tier | Files | Bytes | Programs |
| --- | ---: | ---: | --- |
| Byte | 70,551 | 1,404,213,583 | qq, C, Rust, Go, Zig, Blood and ripgrep with `--no-ignore --no-unicode` |
| Repository | 62,251 | 1,310,700,888 | qq with `repo` and standard ripgrep with Unicode and local ignore files enabled |

The repository tier excludes `tools/`, `drivers/net/wireless/` and `*.dts` outside `arch/arm64/`. The Python oracle applies these path conditions directly. The qq program reads nested `.gitignore` files and applies ordered glob, directory, root-relative and negation rules. This covers the fixture's rules. It doesn't implement all of Git's ignore semantics. Ripgrep ignores parent and global rules so local machine settings can't change the input.

| Query | Mode | Pattern | Matching lines in byte / repository mode |
| --- | --- | --- | ---: |
| Literal | fixed | `spin_lock` | 44,734 / 41,928 |
| Regex | regex | `EXPORT_SYMBOL(_GPL)?\([A-Za-z_][A-Za-z0-9_]*\)` | 36,441 / 34,589 |
| Rare | fixed | `start_kernel(void)` | 14 / 14 |

The timed patterns use shared ASCII semantics. Go's regexp package decodes UTF-8. Rust uses byte regexes, C and Zig use PCRE2, Blood uses its regex package with Unicode disabled, and qq uses `std/regex`. The repository comparison exercises default ripgrep features on these patterns. It doesn't test general Unicode regex equivalence.

## Contract

From the search root, pass `WORKERS fixed PATTERN` or `WORKERS regex PATTERN` to each local executable. The worker count is 1 through 64. The pattern must be nonempty and contain no LF. Only qq accepts an optional fourth argument, `repo`. The runner invokes upstream ripgrep with its native command line.

Skip dotfiles, hidden directories and symbolic links. Count lines containing at least one match. LF ends a line, CR stays in the line, and an unterminated final line counts. Write `./path`, NUL, the positive decimal count and LF for each matching file. Paths can contain line breaks. The driver rejects duplicates and compares sorted records outside the timed region. Each application returns success on an empty result. The runner handles ripgrep's exit code 1 for that case.

All six local programs exclude an entire file if any block contains a NUL. The controls include a NUL after a matching line and a full block. Ripgrep can report matches before discovering a late NUL, so its controls use an early NUL. The timed trees contain only text.

A repeated group on a long line checks that the C and Zig programs retry with the PCRE2 interpreter when they exhaust its JIT stack. Other checks cover block splits, optional prefixes, blank lines, raw bytes, nested ignore rules, links, wide directories and malformed arguments.

qq uses `fs.list_dir`, worker-local stacks with stealing and a bounded wakeup channel. Workers share batches of 16 files in large directories when the queue runs low. Each worker reuses a 64 KiB `File.read_into` buffer and carries unfinished lines across reads. Required literal prefixes skip lines with no possible match. The regex engine checks the whole candidate line. The applications differ in directory traversal, buffering and library choices. Treat the results as end-to-end search times.

## Measurements

The default block has 14 rounds per query and cache state in each tier. The byte tier uses seven rotations of a Williams design and their reversals. In the repository tier, qq and ripgrep take turns going first. Each program occupies every position equally often and follows each other program equally often within rounds. Use `--blocks 2` for 28 rounds.

The static launcher visits the private corpus before every sample. For cold runs it requests `POSIX_FADV_DONTNEED` for each file. For warm runs it reads any file with missing pages. It calls `mincore` as it prepares each file. The aggregate across those observations must have at most 1% resident for cold runs and at least 99% for warm runs. Directory metadata stays warm. Storage-controller caches and the machine-wide page cache aren't flushed.

A monotonic clock measures fork through process exit. `wait4` supplies per-process peak RSS, involuntary context switches and input blocks. Zero RSS readings are unavailable. The report shows the maximum observed RSS and the number of usable readings. Times use the median and the difference between the inclusive 75th and 25th percentiles.

`prepared.json` records compiler versions, flags, source and executable digests, build times, sizes, token counts, safety counts and the qq build receipt. The runner rebuilds the qq program with a receipt outside the timer and compares the executable hashes before and after stripping. Build times exclude dependency downloads and stripping. Executable sizes exclude shared libraries such as PCRE2. Zig includes header translation, Blood runs a package check first, and upstream ripgrep is the installed executable. Tests live in the shared fixture and control files. `runs/` holds individual samples and `summary.json` holds the comparisons. The runner verifies sources, binaries, file paths, contents and expected outputs before and after measurement. The digest includes empty directories.

The runner counts each application source in `prod_o200k`, including comments. It counts the formatted qq source again in `qq_pretty_prod_o200k`. Each program has zero language-specific `test_o200k` tokens because all use the same external controls. The `shared_fixture_o200k` count covers the shared fixtures, reference and checks. Manifests, libraries and the timing driver are excluded.
