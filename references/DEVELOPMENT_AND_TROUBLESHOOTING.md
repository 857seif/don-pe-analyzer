# 06 // RUST DEVELOPMENT & TROUBLESHOOTING

## 1. Before touching source

```sh
git status --short --branch
git diff --stat
git log -5 --oneline --decorate
```

Read:
- `CONTRIBUTING.md` if present;
- `Cargo.toml` and `Cargo.lock`;
- toolchain file;
- CI workflows;
- relevant source module and callers;
- tests and fixtures.

Preserve all uncommitted work.

## 2. Standard validation

Only use the checks supported by the current project configuration:

```sh
cargo fmt --check
cargo check
cargo test
cargo build --release
```

For feature-specific builds, inspect the manifest and CI matrix first. The GUI may be feature-gated; do not assume the default feature set.

## 3. Diagnostics to collect

```sh
rustc --version
cargo --version
rustup show
git status --short --branch
git rev-parse HEAD
```

Also record OS, architecture, exact command, full error output, target triple, and enabled features.

## 4. Troubleshooting matrix

| Symptom | Investigate |
|---|---|
| `don` not found | Executable path, PATH, target-specific filename |
| Missing GUI binary | Feature flags, binary targets, build output |
| Linker/system dependency error | OS-specific requirements from CI/docs |
| Unsupported file | Magic/type detection and parser coverage |
| Parse failure | Truncation, malformed input, unsupported format, parser bug |
| CLI flag rejected | Current version and per-command `--help` |
| Report not written | Output path, permissions, serializer error |
| GUI fails, CLI works | Native GUI dependencies and GUI startup path |
| GUI/CLI results differ | Version, settings, input hash, shared engine path |
| Cargo build fails | MSRV, dependency resolution, features, compiler diagnostics |

## 5. Focused fix protocol

1. Reproduce the failure on the same version.
2. Record input hash and environment.
3. Reduce to a minimal harmless fixture where possible.
4. Trace the call path and error handling.
5. Make the smallest coherent change.
6. Add or update a regression test.
7. Run formatting, checks, tests, and release build.
8. Report exact results and remaining limitations.

Never say a test passed unless it was run successfully.

## 6. Bug report template

```md
# DON Bug Report

## Environment
- OS/version:
- Architecture:
- DON version/commit:
- Rust:
- Cargo:
- Features:

## Reproduction
1.
2.

## Expected behavior
## Actual behavior
## Full error/log
## Input format and SHA-256
## Commands run
## Workaround (if verified)
```

Do not upload confidential samples to public issue trackers.
