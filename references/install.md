# Installing Don

Two binaries ship together in every release:

| Binary | What it is | Needs |
|---|---|---|
| `don` | The command line this skill drives | A terminal |
| `don-gui` | The native desktop window (egui) | A graphical session |

Both are the same analysis engine. Everything the GUI shows has a command behind it.

Current release as of this writing: tag `V1`, published 2026-12-07, version `2.0.2`. The installers do not hard-code that - they ask the GitHub API for the latest release every time they run.

## What the installers do

`scripts/install.sh` (POSIX shell) and `scripts/install.ps1` (PowerShell 5.1+ / 7+) both:

1. Detect the OS and the CPU architecture of the machine they are running on.
2. Ask `https://api.github.com/repos/857seif/don-pe-analyzer/releases/latest` for the release and its assets.
3. Pick the asset whose name matches the OS and architecture. Nothing is guessed from a URL pattern.
4. Fail with a clear message listing the assets that do exist when nothing matches - and point at the source build.
5. Download the archive, check its SHA-256, verify the archive is intact, unpack it.
6. Put `don` (and `don-gui` unless `--no-gui`) in a sensible directory, mark it executable.
7. Run `don --version` to prove the binary starts on this machine, and print the version, the path and the checksum.
8. Print the one line needed to put the directory on `PATH` if it is not there already.

If step 7 fails, the installer says why (usually a glibc or CPU mismatch) and removes nothing, so you can inspect the unpacked files.

## Quick install

Linux and macOS:

```sh
sh scripts/install.sh
```

```sh
# options
sh scripts/install.sh --dir "$HOME/bin"     # install somewhere else
sh scripts/install.sh --version V1          # pin a release tag
sh scripts/install.sh --no-gui              # command line only
sh scripts/install.sh --dry-run             # resolve and report, download nothing
```

Environment overrides: `DON_INSTALL_DIR` (same as `--dir`), `DON_VERSION` (same as `--version`), `DON_SHA256` (require this exact archive checksum and refuse anything else), `GITHUB_TOKEN` (raises the GitHub API rate limit).

Windows PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -InstallDir C:\tools\don
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Version V1 -NoGui
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -DryRun
```

Parameters mirror the shell script: `-InstallDir`, `-Version`, `-NoGui`, `-DryRun`, `-Sha256`. The default install directory is `%LOCALAPPDATA%\Programs\Don`, and the installer adds it to the **user** `PATH` (no administrator rights, no machine-wide change).

## Platform support

| Platform | Released asset | Notes |
|---|---|---|
| Windows x86-64 | `don-windows-x86_64.zip` | Windows 10 and newer. Windows 7/8.x are not supported by released builds - the Rust standard library imports `GetSystemTimePreciseAsFileTime`, which those versions lack. |
| Linux x86-64 | `don-linux-x86_64.zip` | Needs glibc **2.35 or newer** and `liblzma.so.5`. Works on Ubuntu 22.04+, Debian 12+, Fedora 36+, RHEL/Rocky 9+. Fails on Ubuntu 20.04, Debian 11, CentOS 7 and anything musl-based (Alpine). |
| Linux arm64, macOS (Intel or Apple silicon), Windows arm64 | none | No asset is published. The installer stops with the asset list and the build instructions. |
| Anything else | none | Build from source. |

The Linux binary is dynamically linked against glibc, `liblzma`, `libgcc_s` and `libm`. It is not a static binary, so "copy it into a scratch container" only works on a glibc 2.35+ image.

## Manual install

When a script cannot run (no network on this host, restricted PowerShell, air-gapped evidence machine), do it by hand:

1. Open <https://github.com/857seif/don-pe-analyzer/releases/latest>.
2. Download the asset for the machine: `don-windows-x86_64.zip` or `don-linux-x86_64.zip`.
3. Unpack it. The archive contains `don`, `don-gui`, `README.md`, `CHANGELOG.md`, `LICENSE` and `NOTICE`.
4. Move the binaries somewhere on `PATH`, for example:

```sh
mkdir -p ~/.local/bin
unzip -o don-linux-x86_64.zip -d ~/.local/bin
chmod +x ~/.local/bin/don ~/.local/bin/don-gui
export PATH="$HOME/.local/bin:$PATH"
don --version
```

```powershell
Expand-Archive -Path .\don-windows-x86_64.zip -DestinationPath "$env:LOCALAPPDATA\Programs\Don" -Force
& "$env:LOCALAPPDATA\Programs\Don\don.exe" --version
```

Keep `LICENSE` and `NOTICE` next to the binaries. Don is GPL-2.0-or-later; passing the binaries on means passing the licence with them.

The smaller `don.zip` asset is a Windows-only archive containing just `don.exe`. Use it when you want the command line without the GUI.

## Air-gapped evidence machines

Do this on a connected machine, then carry the result across:

```sh
sh scripts/install.sh --dir /tmp/don-offline --dry-run   # see which asset will be chosen
curl -L -o don-linux-x86_64.zip https://github.com/857seif/don-pe-analyzer/releases/latest/download/don-linux-x86_64.zip
sha256sum don-linux-x86_64.zip                            # record this
```

Carry the zip (and the checksum) to the isolated machine, verify the checksum there, then unpack and `chmod +x` as above. Don needs no network for any analysis command; only `vt`, `dynamic`, `ai-summary` and the installers themselves reach out.

## Containers and CI

- Use a glibc 2.35+ base image (`ubuntu:22.04`, `debian:12`, `fedora:latest`). Alpine will not run the released binary.
- Nothing in the tool needs a display, but `don-gui` does. Do not install the GUI in CI (`--no-gui`).
- Analysis commands are CPU-bound and read-only on their input. `unpack`, `carve --out`, `pseudo --out`, `case`, `report`, `yara*`, `vm-handoff` write files - give them a writable directory.
- Exit codes do not reflect findings (see `cli.md`). A CI job that must fail on a suspicious file has to parse `triage --json` or folder `triage --csv` itself.

```yaml
# example CI step
- run: sh scripts/install.sh --no-gui --dir "$HOME/.local/bin"
- run: don ./build/app.exe triage --json > triage.json
- run: python3 -c "import json,sys; d=json.load(open('triage.json')); sys.exit(0 if d['score'] < 40 else 1)"
```

## Updating

Re-run the installer. It resolves the latest release again and replaces the binaries in place. To pin a version instead, pass `--version <TAG>`.

Check what is installed at any time:

```sh
don --version
sha256sum "$(command -v don)"
```

## Uninstalling

```sh
rm -f ~/.local/bin/don ~/.local/bin/don-gui
rm -rf ~/.config/don          # config, VirusTotal key, AI keys, known-good list
```

```powershell
Remove-Item "$env:LOCALAPPDATA\Programs\Don" -Recurse -Force
Remove-Item "$env:APPDATA\don" -Recurse -Force
```

The config directory holds credentials (`vt_key.txt`, `ai_key_<provider>.txt`) and the false-positive list (`known_good.txt`). Delete it deliberately, not as a side effect.

## Building from source

For macOS, arm64, Windows 7, or a platform the releases do not cover.

Requirements: a Rust toolchain at **1.95 or newer** (the crate uses edition 2024), plus a C linker. The GUI feature pulls `eframe`/`winit`, which needs the usual Linux windowing headers; for a command-line-only build, disable it.

```sh
git clone https://github.com/857seif/don-pe-analyzer
cd don-pe-analyzer

# command line only, no GUI dependencies
cargo build --release --no-default-features

# both binaries
cargo build --release
```

Binaries land in `target/release/` (`don`, and `don-gui` when the GUI feature is on). Always build `--release`: a debug build is several times larger and much slower.

Windows 7 needs a nightly toolchain and a rebuilt standard library:

```powershell
rustup toolchain install nightly
rustup component add rust-src --toolchain nightly
cargo +nightly build --release -Z build-std --target x86_64-win7-windows-msvc
```

That target is tier 3 and is not shipped by rustup; the repository documents it as a recipe, not a tested result.

## Verifying a download

GitHub publishes no checksum file for these releases - the asset list is the three archives and nothing else. So:

- The installer verifies the archive is a valid zip, records the SHA-256, and proves the binary runs by calling `--version`.
- To pin a specific build, set `DON_SHA256` (shell) or pass `-Sha256` (PowerShell). The installer then refuses any archive whose checksum differs.
- To check a file someone handed you: `sha256sum don-linux-x86_64.zip` and compare against the checksum the sender recorded.

Nothing in this pipeline replaces a signature. The binaries are unsigned, and Windows SmartScreen or an endpoint agent may quarantine `don.exe` on first run - see `troubleshooting.md`.
