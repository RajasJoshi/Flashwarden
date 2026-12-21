# Contributing to Flashwarden

Issues and pull requests are welcome. For a larger change, open an issue first
so we can agree on the approach.

## Set up

Flashwarden is written in Rust. Install Rust with [rustup](https://rustup.rs)
(on Arch: `sudo pacman -S rustup`, then `rustup default stable`); the oldest
version it builds with is the `rust-version` in `Cargo.toml`.

```sh
cargo build                     # target/debug/flashwarden
cargo run -p flashwarden-cli -- scan --help
```

The code is a Cargo workspace: `crates/flashwarden` is the library (the scan,
the check, the SPDX output and its JSON API for programs such as a GUI), and
`crates/flashwarden-cli` is the `flashwarden` command.

The end-to-end tests compile small made-up projects, so they need the Arm GNU
toolchain (`arm-none-eabi-gcc`, `arm-none-eabi-ar` and newlib), and the
`flashwarden check` tests also need `make`, `cppcheck` and `clang-tidy`; the
Make and CMake ones `cmake` and `ninja`. Without them a test prints
"skipped: needs ..." and passes, and CI, which has them, may still fail.

```sh
cargo test                      # cargo test -- --nocapture shows the skipped ones
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
```

CI also runs every scan and check of the tests with the last Python release
(0.4.0) and compares their output files. To do that yourself:

```sh
python -m venv /tmp/fw-0.4 && /tmp/fw-0.4/bin/pip install "flashwarden[check] @ git+https://github.com/RajasJoshi/flashwarden@v0.4.0"
FLASHWARDEN_REFERENCE=/tmp/fw-0.4/bin/flashwarden cargo test -p flashwarden-cli
```

A difference fails the test that ran the command and names the file and line.
When a difference is on purpose, say so in `CHANGELOG.md`.

## Changes

- Add a test for what you fix or add. Tests use made-up projects only; never
  add real firmware, or files and names that aren't yours to share.
- Keep the SBOM valid SPDX 3.0.1: the end-to-end tests check it against the
  official JSON schema bundled in `crates/flashwarden/data/`.
- Add an entry to `CHANGELOG.md` under the next version. A release bumps the
  version in `Cargo.toml` (and `Cargo.lock`, with `cargo update -w`) and
  `packaging/arch/PKGBUILD` (`pkgver`); the release workflow checks they agree.
- Keep new dependencies to a minimum, and pure Rust, so the release stays one
  static binary.

By sending a pull request, you agree that your contribution is licensed under
the Apache License 2.0, like the rest of the project.
