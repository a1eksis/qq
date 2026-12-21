---
name: qq
description: Write, review, debug and test .qq programs or qq.toml projects with the qq compiler and standard library.
---

# Working in qq

Read the [qq cheatsheet](../../ai.txt) for syntax, ownership and a tested example. If this skill was copied separately, use `ai.txt` from the matching toolchain or source checkout. Check `qq --version` and keep the compiler and `std/` at the same revision.

## Make a change

- Start from the project’s `qq.toml` or the requested source file. Use the self-hosted `qq` for queries. With only the Rust bootstrap compiler, use `qqc check --json FILE` and `qqc test -t interp FILE`.
- `qq x NAME -b 512 FILE` caps the definition, callees and references at 512 bytes. Replace `-b 512` with `--all` to expand `...`. Search std by prefix with `qq find "parse decimal without allocation"`.
- Check borrows, writes and costs with `qq ownership NAME --full --json FILE`. For generics, quote an exact `name` from `qq cost --fn NAME --json FILE`.
- Extend the nearest test. Add a separate case only when it catches a different failure. Use `qq impact NAME --tests FILE` and `qq t --affected NAME FILE` for a quick iteration. Run each affected test root before finishing.

## Check the result

- Run `qq c --json FILE`. Route errors by code and use `qq explain CODE` for details. For a stale view, inspect the reported write and last use. Keep the owner alive and end the borrow before mutation.
- Review `qq check --fix --dry-run --json FILE` before applying suggested repairs. Edit spans use UTF-8 bytes. A preview can return edits and still exit 1. `--fix --atomic` writes only after a clean recheck.
- Check formatting with `qq fmt --check FILE`. Run `qq d FILE` for backend differences and exercise the target the user will run. For safety claims, inspect `unresolved_obligations` and `assumed` in `qq safety --json FILE` even on success.

Use `qq help COMMAND` for target and package flags. See [the specification](../../SPEC.md) for language details and [the stability contract](../../STABILITY.md) for machine-readable interfaces.
