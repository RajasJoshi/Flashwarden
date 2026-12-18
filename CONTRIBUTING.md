# Contributing to Flashwarden

Issues and pull requests are welcome. For a larger change, open an issue first
so we can agree on the approach.

## Set up

```sh
python -m venv .venv
. .venv/bin/activate          # fish: source .venv/bin/activate.fish
pip install -e '.[test]'
```

The end-to-end tests compile a small made-up project, so they need the Arm GNU
toolchain (`arm-none-eabi-gcc`, `arm-none-eabi-ar` and newlib), and the
`flashwarden check` tests also need `make`, `cppcheck` and `clang-tidy`. Without
them they are skipped, and CI, which has them, may still fail.

```sh
python -m pytest -ra          # the summary at the end lists any skipped test
```

## Changes

- Add a test for what you fix or add. Tests use made-up projects only; never
  add real firmware, or files and names that aren't yours to share.
- Keep the SBOM valid SPDX 3.0.1: the tests check it with
  `tools/check_spdx.py` when `spdx-python-model` is installed.
- Add an entry to `CHANGELOG.md` under the next version. A release bumps the
  version in `pyproject.toml`, `flashwarden/__init__.py` and
  `packaging/arch/PKGBUILD` (`pkgver`); the release workflow checks they agree.
- Keep new dependencies to a minimum; Flashwarden needs only PyYAML to run.

By sending a pull request, you agree that your contribution is licensed under
the Apache License 2.0, like the rest of the project.
