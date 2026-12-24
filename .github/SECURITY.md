# Security policy

qq is pre-1.0 and still experimental. I want reports that help keep the compiler, runtime and standard library safe. Please pin `bin/qq`, `qqc` and `std/` to the same revision when you reproduce a problem.

## Report a vulnerability privately

Please use [GitHub Security Advisories](https://github.com/qq-core/qq/security/advisories/new) for suspected vulnerabilities. Do not open a public issue or pull request with an unreleased exploit or secret.

Include the affected release or commit, target, compiler binary, smallest source example, command, observed result and security impact. Say whether the reproduction needs `trust`, `trust arena`, a raw pointer, `uses mem`, `uses sync`, `uses state` or an `Experimental` standard-library module. Sanitizer output and a safe contact or credit preference are useful too.

Please remove credentials, private data and production input before sending a report. I will assess reports against current `main` and the latest release. Backports and disclosure timing are decided case by case, so I do not promise a response time or a backport.

## Scope and current status

qq checks ownership, borrows and declared effects. `trust` and `trust arena` mark code that relies on a programmer-supplied invariant. Raw pointer arithmetic, loads, stores and casting `str` to `bytes` require `mem` or `trust`. `trust` covers only `mem`, while `trust arena` tracks views and uses `alloc`. Public functions declare effects such as `uses mem`, `uses sync` and `uses state`, and a caller cannot silently acquire an undeclared effect. These checks reduce accidental unsafety. They do not make a `trust` block safe by themselves.

The project is pre-1.0. Pin the compiler and standard library to one revision, run `qq check` or `qq safety` and treat diagnostics as part of the security boundary. Read the [stability matrix](../STABILITY.md) before relying on a module in a security-sensitive path.

Security-sensitive reports may cover memory safety, lifetime and view soundness, concurrency teardown, filesystem and descriptor handling, protocol parsing, resource limits or cryptography. A report involving an accepted safe program that reaches memory unsafety is especially important. Reports that depend on an explicit `trust` boundary still help us check that the boundary and its documentation are clear.

Pending Tier 3 network and protocol modules, parser and format modules, and pending Tier 2 `crypto`, `uuid` and `decimal` modules are labelled `Experimental` in the stability matrix. They remain under hardening until resource caps, strict grammar checks, negative controls and bounded fuzzing pass.

## Disclosure

Please keep a report private while we investigate it through the advisory. I will coordinate a fix and public disclosure there when practical. I will credit reporters only with their permission.

For ordinary bugs, use the [public issue tracker](https://github.com/qq-core/qq/issues). If you are unsure whether a problem is security-sensitive, use the private advisory form.
