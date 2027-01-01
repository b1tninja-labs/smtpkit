# Instructions for coding agents

`smtpkit` is a Rust workspace (edition 2024, MSRV 1.85): a sans-I/O SMTP client and server protocol library.
Lines, dot-stuffing and base64 come from `../mxkit/crates/mxkit`; do not copy them here.
`PLAN.md` is the design, `ROADMAP.md` the obligation matrix and the open owner decisions, `docs/rfc-map.md` the RFC
spine. This file takes precedence over `D:\code\AGENTS.md` for work in this project.

## Crates

Three: `smtpkit` (the sans-I/O libraries), `smtpkit-resolver` (DNS I/O) and `smtpkit-server`. `smtpkit` has no default
features: `lookup` is always built; `protocol`, `spf`, `dkim`, `dmarc`, `mtasts`, `tlsrpt`, `feedback` and
`dmarc-report` are the rest. Programs that only check policy must not gain the protocol, SASL or cryptography from it.
A new dependency of `smtpkit` is optional and belongs to the features that use it.

## Commands

Run these from this directory; all must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps --all-features   # with RUSTDOCFLAGS=-D warnings

Tests and `--all-targets` turn every feature on, so also check each feature set by itself:

    cargo clippy -p smtpkit --no-default-features -- -D warnings
    cargo clippy -p smtpkit --no-default-features --features <feature> -- -D warnings

## Invariants

1. **The matrix and the code agree.** `ROADMAP.md` rows are `Status | Obligation | Anchor | Test`. A row is `[ok]` only
   when the named test exists and would fail if the behaviour regressed. Open rows have `#[ignore]` stubs; fill them
   in, never delete them. `roadmap_rows.rs` checks this.
2. **No number or wording from memory.** RFCs through the `rfc_*` tools of `primarysource`, errata included. Read a
   section before building on it and record it in `docs/rfc-map.md`.
3. **Sans-I/O.** No socket, clock, file or entropy source in the protocol crates (`smtpkit`); only `smtpkit-server` and `smtpkit-resolver` do I/O. Randomness is a caller's
   argument.
4. **The peer is hostile, at both ends.** Bound every line, list and count before allocating for it. A bare CR or LF
   is an error, never repaired.
5. **No command injection.** A value the caller supplies that holds CR, LF or NUL is refused before it is written.
6. **STARTTLS:** plaintext buffered past the reply that accepts it is never read as protected data.
7. **No secret in a log, an error message or `Debug` output.**
8. **No third-party dependency** (portfolio rule). Sibling first-party crates only, with the reason in the commit
   message. `unsafe` is forbidden by the lint table.
9. **Tests never touch a real mail server** and never send mail: in-memory transcripts or loopback peers only.

## Rules

- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Write scratch output outside the repository; never `git add -A`.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.
