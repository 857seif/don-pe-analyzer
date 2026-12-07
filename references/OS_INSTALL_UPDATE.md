# 03 // OS INSTALLATION, UPDATE & BUILD

## 1. Installation philosophy

- Use official DON GitHub releases or the official repository.
- Match the user's OS and CPU architecture.
- Prefer stable releases unless the user explicitly wants development HEAD.
- Verify published checksums/signatures when available.
- Do not invent asset filenames or download URLs.
- Do not run installers or elevated commands without approval.
- Preserve the existing binary and user data until the new build is verified.

## 2. Official release endpoints

| Resource | URL |
|---|---|
| Repository | https://github.com/857seif/don-pe-analyzer |
| Releases | https://github.com/857seif/don-pe-analyzer/releases |
| Tags | https://github.com/857seif/don-pe-analyzer/tags |
| Latest release API | https://api.github.com/repos/857seif/don-pe-analyzer/releases/latest |
| All releases API | https://api.github.com/repos/857seif/don-pe-analyzer/releases |

## 3. Detect the host

### Windows PowerShell

```powershell
$PSVersionTable
[System.Runtime.InteropServices.RuntimeInformation]::OSDescription
[System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
Get-Command don -ErrorAction SilentlyContinue
rustc --version
cargo --version
git --version
```

### Windows CMD

```bat
ver
echo %PROCESSOR_ARCHITECTURE%
where don
rustc --version
cargo --version
git --version
```

### Linux

```sh
uname -a
cat /etc/os-release
uname -m
command -v don
rustc --version
cargo --version
git --version
```

### macOS

```sh
sw_vers
uname -m
command -v don
rustc --version
cargo --version
git --version
```

## 4. Choose a compatible release

1. Query official release metadata.
2. Exclude drafts; identify prerelease status.
3. Enumerate every published asset.
4. Match OS, architecture, and binary/package format.
5. Check CI target matrix for supported builds.
6. Inspect checksums/signatures.
7. Read release notes for breaking changes.
8. If no matching binary exists, investigate source build support.

Do not assume an x86_64 Windows asset runs on ARM64, or that a Linux binary works on every distribution.

## 5. Windows source build

First inspect the repository's Rust version requirement, toolchain pin, feature flags, and CI.

Typical workflow:

```powershell
git clone https://github.com/857seif/don-pe-analyzer.git
Set-Location .\don-pe-analyzer

git status --short --branch
git log -1 --oneline

rustc --version
cargo --version

cargo fmt --check
cargo check
cargo test
cargo build --release
```

Only run `git pull --ff-only` in a known checkout after checking for local changes. Never discard modifications to make an update easier.

## 6. Linux source build

```sh
git clone https://github.com/857seif/don-pe-analyzer.git
cd don-pe-analyzer

git status --short --branch
git log -1 --oneline

rustc --version
cargo --version

cargo fmt --check
cargo check
cargo test
cargo build --release
```

Inspect CI/docs for native packages before using a package manager. A headless server may not support GUI dependencies; verify whether the project exposes a CLI-only feature configuration.

## 7. macOS source build

```sh
git clone https://github.com/857seif/don-pe-analyzer.git
cd don-pe-analyzer

rustc --version
cargo --version
cargo fmt --check
cargo check
cargo test
cargo build --release
```

Verify the release target and GUI native dependencies first. Do not claim macOS GUI support solely because Rust compilation starts.

## 8. Update and rollback protocol

| Step | Action |
|---:|---|
| 1 | Identify installed version and installation source |
| 2 | Check latest official stable release |
| 3 | Read intervening release notes |
| 4 | Check configuration/data compatibility |
| 5 | Preserve old binary and configuration |
| 6 | Install side-by-side or use a reversible replacement |
| 7 | Verify version and help output |
| 8 | Run a harmless smoke test |
| 9 | Keep rollback path until user confirms |

Never run destructive cleanup (`git reset --hard`, `git clean -fdx`, recursive forced deletion) without explicit approval.

## 9. Build verification record

| Field | Record |
|---|---|
| OS/version | |
| Architecture | |
| Rust/Cargo | |
| DON version/commit | |
| Cargo features | |
| Commands run | |
| Build result | |
| Warnings/errors | |
| Output binary | |
| Rollback location | |

Do not claim a build succeeded unless the command completed and output confirms it.
