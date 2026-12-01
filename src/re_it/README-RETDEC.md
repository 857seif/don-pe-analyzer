# RetDec-RS

A powerful **Rust** front-end for the **RetDec v5.0** installation in this folder.
It is a drop-in replacement for `retdec-decompiler.exe` and `retdec-fileinfo.exe`,
with extra features: streamed logs, JSON reports, batch mode, installation doctor,
a GUI, and shell completions.

> The project does not reimplement the RetDec engine (Capstone → LLVM IR → HLL).
> It uses the binaries and libraries already present in `bin/` and `share/retdec/`;
> Rust is only the interface.

---

## Build / Install

All project files live in `E:\cpp\seif\` (separate from RetDec's own folders), and the
resulting executables are placed in `E:\cpp\seif\bin\`.

The toolchain is pinned to `1.98.1-x86_64-pc-windows-gnu` via `rust-toolchain.toml`
(the default toolchain on this machine produces executables Windows cannot run).

```bat
cd /d E:\cpp\seif

:: CLI only
install.bat

:: CLI + GUI
install.bat --gui
```

Or manually:

```bat
cargo build --release --bin retdec-rs
cargo build --release --features gui --bin retdec-gui
copy target\release\retdec-rs.exe bin\
copy target\release\retdec-gui.exe bin\
```

Once copied to `seif\bin\`, the tool auto-detects the RetDec tree by walking up from
its own executable. You can also set it explicitly with `--retdec-root E:\cpp` or
`set RETDEC_ROOT=E:\cpp`.

---

## Usage

### 1) Decompile a file (all retdec options supported 1:1)

```bat
retdec-rs sample.exe -o out.c -v
retdec-rs sample.bin -m raw -a x86 -e little -b 32 -s
retdec-rs sample.exe --select-functions main,add --backend-no-opts --timeout 120
retdec-rs sample.exe -f json --json-report report.json
```

Our extra options: `-v` prints every line, `-q` prints only the final result,
`--dry-run` prints the command without running it, `--timestamps` adds timestamps,
`--no-color` disables colours.

On success the tool lists generated files and their sizes:
`.c` / `.c.json` / `.ll` / `.bc` / `.dsm` / `.config.json` / `.dot`.

### 2) File information

```bat
retdec-rs info --json --strings sample.exe
retdec-rs info --similarity -v sample.dll
```

### 3) Batch mode

```bat
retdec-rs batch *.exe -- -s --timeout 120
retdec-rs batch a.exe b.exe -o "out\{name}.c"
```

### 4) Installation doctor

```bat
retdec-rs doctor
```

Checks the binaries, config file, support data and DLLs, and prints the RetDec version.

### 5) Shell completions

```bat
retdec-rs completions powershell
retdec-rs completions bash
retdec-rs completions zsh
```

### 6) Graphical interface

```bat
retdec-gui.exe
```

Same idea as `run.py`, but without Python: pick or drop a file, choose an output
folder, quick options, live log, progress bar, cancel button, and generated files
shown immediately.

> When **Raw mode** is enabled, the GUI automatically supplies the options RetDec
> requires (`-a x86 -e little -b 32 --raw-section-vma 0x0 --raw-entry-point 0x0`).
> Override them with the Arch/VMA fields or the "Extra retdec flags" field. This
> prevents the `option --raw-section-vma must be set` error.

---

## Quick comparison

| Old command | New command |
|---|---|
| `retdec-decompiler.exe file.exe -o out.c` | `retdec-rs file.exe -o out.c` |
| `python run.py` | `retdec-gui.exe` |
| `retdec-fileinfo.exe -j file.exe` | `retdec-rs info -j file.exe` |
| — | `retdec-rs doctor` / `batch` / `--json-report` |

---

## Source layout

```
seif/
  Cargo.toml
  rust-toolchain.toml
  install.bat
  src/
    lib.rs
    main.rs              CLI
    bin/retdec-gui.rs    GUI (feature `gui`)
    cli/parser.rs        argument parser + help
    cli/completions.rs   completion generator
    core/install.rs      install detection + doctor
    core/options.rs      all retdec options with validation
    core/runner.rs       process execution + streaming + artifacts + JSON
    core/output.rs       colours + phase tracking
```

Run tests with `cargo test`.
