# Contributing Guidelines

Thanks for your interest in contributing! This workspace is a from-scratch
Rust implementation of an I2P router targeting wire interoperability with
independent I2P implementations (see `README.md` for the current status).
## Build, test, run

- **Windows: load the MSVC environment first.** On the default
  `x86_64-pc-windows-msvc` target `cargo` cannot find `link.exe`, `LIB` or the
  Windows SDK by itself, so a bare shell fails with
  ``error: linker `link.exe` not found``. Either start the shell from
  vcvars, or use the wrapper — it loads the environment, runs cargo and exits:
  `powershell -NoProfile -ExecutionPolicy Bypass -File tools\cargo-vs.ps1 -Task build`
  (`-Task test|check|clippy|run`, `-Package <crate>`, `-Extra "--release"`).
  The environment is per-process; a new terminal starts without it.
- `cargo build --workspace` and `cargo test --workspace` — all suites must
  stay green and the workspace must stay warning-free.
- `cargo clippy --workspace --all-targets -- -D warnings` is part of the
  gate; a warning fails the build, not a review comment.
- `cargo doc --workspace --no-deps` under `RUSTDOCFLAGS=-D warnings` is also
  part of the gate (CI job `docs`). It catches what the `doc_links` test
  cannot: an intra-doc link to a **private** item, a lazy continuation in a
  doc list, a broken `[`Type`]` path. A `cargo doc` failure is invisible to
  `cargo test` and `cargo clippy`, so run it before pushing.
- The documentation links are checked by a test
  (`crates/i2p-router/tests/doc_links.rs`): a relative link in `docs/`,
  `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `task_progress.md` or the
  root `rfc_*.md` files that points at a missing file fails the suite. Same
  gate as CI (`.github/workflows/ci.yml`), which runs clippy + tests on Linux
  and Windows plus a rustdoc build with `-D warnings`.
- If an interrupted build leaves `target/debug/incremental` corrupted
  (`did not finalize incremental compilation session` / `LNK1120: unresolved
  externals`), rebuild with `CARGO_INCREMENTAL=0` or `cargo clean -p <crate>`.
  That is a local `target/` problem, not a code problem.
- **`LNK1104: cannot open file …\curve25519_dalek_derive-*.dll`** is the same
  class of local problem, with a specific cause: `rust-analyzer` loads
  proc-macro DLLs to expand macros and keeps them mapped, so `link.exe` cannot
  overwrite the file it built earlier. `cargo clean` fails too — the file is
  locked, not corrupt. Stop the helpers (`rust-analyzer` respawns them) and
  rebuild:
  ```powershell
  Get-Process rust-analyzer-proc-macro-srv | Stop-Process -Force
  powershell -NoProfile -ExecutionPolicy Bypass -File tools\cargo-vs.ps1 -Task build
  ```
  It shows up after a toolchain change (everything recompiles at once) and
  whenever the editor has been open across a build. Reloading the VS Code
  window works as well.
- The full suite takes ~40 s (`cargo test --workspace --all-targets`: 883 tests
  in 35 targets, 2026-11-28);
  the long poles are the crypto suite (~18 s) and the router binary suite
  (~10 s). It used to be ~10 minutes because
  `daemon::tests::test_shutdown_request` waited out the whole 90 s production
  shutdown timeout — the test now uses 1 s.
- Live runs (Windows dev):
  - Stop `i2p-router.exe` before rebuilding (file lock on the exe).
  - `$env:RUST_LOG="i2p_router=info,i2p_router::ssu2=debug,i2p_transport_ssu2=debug,ntcp2=warn"`
    then `.\target\debug\i2p-router.exe *> run.log`.
  - **A redirected log can stay empty for a long time.** Rust's stdout is
    block-buffered when it is not a terminal, so an `info`-level run writes
    nothing visible for many minutes (measured 2026-11-28: 0 bytes after
    17 minutes) — buffered output is lost if the process is killed. For a live
    investigation use a chatty filter (`i2p_router::dest=debug` filled the
    buffer in seconds) or read `/api/status`, which is always current.
  - PowerShell `*>` logs are UTF-16 with ANSI styling — strip `\x1b\[[0-9;]*m`
    before grepping.
- Portable release (no VC++ Redistributable needed): see the
  "Portable Windows release" section in `README.md` (`+crt-static`).

## Code style

- **English in code** — comments and identifiers. No Cyrillic in source
  files; markdown documents may be Russian (the full-audit reports are).
- **One voice for comments.** Every comment in a `.rs` file is written in
  English, in ASCII, as calm and exact prose with a Proustian inclination:
  complete sentences, subordinate clauses that qualify the thought, and only a
  restrained image where it clarifies the mechanism. Clipped fragments and
  exclamations are out of place. Comments explain *why* (protocol quirks, wire
  behaviour, specification sections), not *what*.
- **No sibling-project names in comments.** Never cite other I2P
  implementations by name or point at their source trees; describe the required
  behaviour in neutral protocol terms instead.
- **Formatting is hand-made, not `rustfmt`.** `rustfmt.toml` sets
  `disable_all_formatting = true` so `cargo fmt` cannot reflow the tree: the
  layout follows the protocol (wire layouts, reference call order, comment
  blocks next to the constants they explain) and a blanket reformat would bury
  real changes in review diffs and break the line references used throughout
  `docs/`. Match the surrounding code; clippy is the only style gate.
- **No dead code — and no blanket exemptions.** Delete instead of allowing.
  Module-level `#![allow(dead_code)]` is forbidden: it switches the check off
  for everything added to that file later. When an item genuinely has to stay
  (a parsed config knob, a diagnostic counter, a unit-test accessor), put one
  `#[allow(dead_code)] // reason` on the *struct or impl*, not on the file and
  not once per field, and add it to the inventory in
  [`docs/DEAD_CODE.md`](docs/DEAD_CODE.md) with a verdict. The gate
  (`clippy --all-targets -- -D warnings`) fails on any newly unreachable item,
  so this is enforced rather than requested.
- Never leave `cfg(any())`-disabled modules behind — a `.rs` file outside the
  `mod` tree is dead; remove it.
- Wire-facing changes must be small and verified: check the golden vectors
  under `tools/` (`gen_ssu2_*.py`, `su3_check.py`) and the normative
  specification before touching serialization.

## Tests

- Unit tests live next to the logic they cover; integration tests in
  `crates/*/tests/` only exercise public APIs.
- SSU2 wire tests assert byte-exact fixtures generated by
  `tools/gen_ssu2_*.py`; NTCP2 has wire-format regression tests
  (`crates/i2p-transport-ntcp2/tests/ntcp2_wire_format.rs`).
- After transport changes, run a live smoke and check the standard markers
  (sessions established, tunnel tests, peer-test outcome) — `task_progress.md`
  records the current expectations.

## Documentation

- `docs/README.md` is the index; keep it current when adding or retiring a
  document.
- Update `CHANGELOG.md` for user-visible changes.
- Keep `docs/TRANSPORT_STATUS.md` current; detailed engineering notes go to
  `task_progress.md`, and forward-looking work goes to `docs/ROADMAP.md`
  (add an item with a first step and an acceptance criterion, or tick an
  existing one — do not leave “open items” only in an audit report).
- The protocol RFCs at the repo root (`rfc_noise_protocol_framework.md`,
  `rfc_ntcp2_i2p_transport.md`, `rfc_ssu2_i2p_udp_transport.md`,
  `rfc_ecies_x25519_aead_ratchet.md`) describe the protocols as implemented
  and verified; keep their verification appendices in sync when behavior
  changes (known lag: the 2026-09-24 NTCP2/SSU2 PQ-hybrid additions).

## Pull requests

- Keep patches minimal and focused; state the protocol/spec reference that
  justifies the change in the description.

Happy hacking!
