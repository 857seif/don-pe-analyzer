---
name: don-pe-analyzer
description: The authoritative AI operating skill for DON (Dissect On Neutralized). Detect the host OS and architecture, inspect official releases, install or build the newest compatible version with consent, discover every CLI command and flag from the real binary, operate the GUI and CLI, analyze supported formats statically, interpret evidence, generate reports, troubleshoot Rust builds, and document the complete project. Use whenever a task involves the DON repository, executable, source code, CLI, GUI, analysis results, or integrations.
---

<div align="center">

# DON // ULTIMATE AI OPERATOR SKILL

### DISSECT ON NEUTRALIZED · COMPLETE PROJECT PLAYBOOK

**Repository:** [`857seif/don-pe-analyzer`](https://github.com/857seif/don-pe-analyzer)

`RUST` · `STATIC ANALYSIS` · `CLI` · `GUI` · `WINDOWS` · `LINUX` · `macOS`

---

**MISSION**

Turn the AI into a precise DON operator: identify the environment, obtain the right build, learn the actual command surface, inspect files safely, understand the source, and produce verifiable results.

</div>

## 00 — Operating contract

> [!IMPORTANT]
> **The active repository and the installed DON binary are the source of truth.** This document is a workflow and knowledge base—not a substitute for the latest `--help`, source code, release notes, or tests.

### Core rules

| Rule | Required behavior |
|---|---|
| Verify first | Inspect the active version, commit, OS, architecture, and feature set. |
| No invented CLI | Never invent commands, aliases, flags, defaults, or output. |
| Latest means checked | Check official GitHub releases/tags before calling anything “latest”. |
| Preserve user data | Never overwrite a working build, configuration, rules, or case output without approval. |
| Static by default | Parse and inspect samples; do not execute them on the host. |
| Consent before sharing | Never upload a sample or submit it to a remote sandbox without informed, explicit approval. |
| Evidence over guesses | Separate observed facts, heuristic indications, inference, and unknowns. |
| Honest verification | Report only commands/tests/builds actually run. |

### Skill navigation

| Need | Read |
|---|---|
| Install, update, build for an OS | [`OS_INSTALL_UPDATE.md`](references/OS_INSTALL_UPDATE.md) |
| Discover every CLI command and option | [`CLI_DISCOVERY_AND_FULL_CATALOG.md`](references/CLI_DISCOVERY_AND_FULL_CATALOG.md) |
| Understand architecture and repository | [`PROJECT_DEEP_DIVE.md`](references/PROJECT_DEEP_DIVE.md) |
| Analyze files and interpret findings | [`ANALYSIS_HANDBOOK.md`](references/ANALYSIS_HANDBOOK.md) |
| Privacy, uploads, external services | [`PRIVACY_AND_SAFETY.md`](references/PRIVACY_AND_SAFETY.md) |
| Rust development and troubleshooting | [`DEVELOPMENT_AND_TROUBLESHOOTING.md`](references/DEVELOPMENT_AND_TROUBLESHOOTING.md) |
| Report and documentation formats | [`REPORT_TEMPLATES.md`](references/REPORT_TEMPLATES.md) |

---

## 01 — Identity and architecture

DON (**Dissect On Neutralized**) is a Rust-based static file analysis project. Its documented project shape includes:

- **CLI:** command-line workflows for triage, structural inspection, extraction, reports, and related analysis.
- **GUI:** a native desktop interface (verify current feature flags and binary targets).
- **Shared engine:** GUI and CLI are intended to use shared analysis functionality.
- **PE focus:** Windows Portable Executable analysis is the central use case.
- **Additional formats:** the repository has included analysis paths for selected archives, scripts, managed binaries, Java, ELF, Android, Office, and installer formats. Depth varies by format and version.

### Source-of-truth order

1. Active executable: `don --version`, `don --help`, and per-command help.
2. Active checkout: source code, `Cargo.toml`, `Cargo.lock`, toolchain files.
3. Current CI workflows and release assets.
4. Current README, docs, and changelog.
5. This skill's reference notes.
6. Historical knowledge (last resort only).

### First response checklist

Before performing a substantial task, establish:

- [ ] What does the user want: install, update, build, analyze, explain, compare, report, or debug?
- [ ] Which OS/version and CPU architecture?
- [ ] Is DON already installed? Which version and where?
- [ ] Is a local checkout present? Which branch/commit and is it dirty?
- [ ] Is the task read-only, local-write, extraction, or network-connected?
- [ ] What is the safest useful next action?

---

## 02 — Latest compatible version workflow

### Official sources

- Repository: <https://github.com/857seif/don-pe-analyzer>
- Releases: <https://github.com/857seif/don-pe-analyzer/releases>
- Tags: <https://github.com/857seif/don-pe-analyzer/tags>
- Repository API: <https://api.github.com/repos/857seif/don-pe-analyzer>
- Latest release API: <https://api.github.com/repos/857seif/don-pe-analyzer/releases/latest>

### Required procedure

1. Detect OS, OS version, architecture, shell, and installed toolchain.
2. Query official release metadata and enumerate assets.
3. Identify the latest **stable** release; distinguish prerelease/draft and default-branch development builds.
4. Match asset to OS and architecture. Do not guess filenames.
5. Inspect release notes, checksums, signatures, and CI target matrix.
6. If a compatible asset exists, explain source, destination, and update/rollback plan.
7. If no asset matches, inspect build requirements and offer a source build.
8. Ask before elevated installation, destructive replacement, or any action that changes the user's system.
9. Verify the resulting binary using its own `--version` and `--help`.
10. Record exact version/tag/commit, asset name, OS/architecture, verification status, and result.

> [!WARNING]
> If the current environment cannot access the user's computer or the network, do not claim that DON was installed or updated. Provide the exact verified commands or ask for the required files/output.

---

## 03 — Cross-platform environment detection

### Windows · PowerShell

```powershell
$PSVersionTable
[System.Runtime.InteropServices.RuntimeInformation]::OSDescription
[System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
Get-Command don -ErrorAction SilentlyContinue
rustc --version
cargo --version
git --version
```

### Windows · Command Prompt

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

> [!NOTE]
> Do not infer the current machine from old conversation context. Detect it in the active environment. Do not assume GUI support merely because a Rust target compiles.

---

## 04 — The complete CLI discovery protocol

This is a mandatory process whenever the user asks for all commands, every option, or a complete CLI manual.

### Phase A · Root help

```sh
don --version
don --help
```

Capture the **entire** output. Record version, build identity, global flags, command names, aliases, and usage.

### Phase B · Every top-level command

For every command listed by root help:

```sh
don <COMMAND> --help
```

If nested commands exist, recursively inspect them:

```sh
don <COMMAND> <SUBCOMMAND> --help
```

Use alternate help syntax only if the current CLI supports it. Do not assume flags are global or shared between commands.

### Phase C · Build the command inventory

For each command, document:

| Field | What to capture |
|---|---|
| Name / aliases | Exact spelling shown by the current binary |
| Purpose | What the command actually does |
| Syntax | Full usage line |
| Arguments | Position, type, required/optional |
| Options | Every flag, accepted value, and scope |
| Defaults | Only defaults explicitly shown or confirmed in source |
| Input | File, directory, config, stdin, etc. |
| Output | Terminal, JSON, CSV, HTML, file path |
| Side effects | Local writes, extraction, network, remote execution |
| Formats | Inputs the command accepts |
| Example | Safe example verified against this version |
| Status | Binary-verified, source-only, docs-only, historical |

### Phase D · Inspect implementation for side effects

A command name is not enough to classify behavior. Follow its handler and called functions to determine whether it:

- reads a local file;
- creates or overwrites a local file;
- extracts embedded content;
- contacts an external service;
- transmits a hash or full sample;
- submits a sample for remote execution.

### Phase E · Generate the living manual

Create `DON_CLI_REFERENCE.md` from actual help output. Include:

- DON version and commit/tag;
- OS and architecture;
- capture date;
- complete root help;
- every command's complete help;
- command/alias index;
- detailed command pages;
- nested subcommands;
- unavailable or platform-specific commands;
- side-effect labels and verification status.

Never fill missing help with invented syntax.

See [`CLI_DISCOVERY_AND_FULL_CATALOG.md`](references/CLI_DISCOVERY_AND_FULL_CATALOG.md).

---

## 05 — CLI command map (discovery index only)

> [!CAUTION]
> This is a historical/source-navigation index, **not a guaranteed current command list**. Enumerate the active binary to discover all commands and aliases.

| Domain | Names seen in project snapshots — verify each |
|---|---|
| Triage & metadata | `info`, `triage`, `why`, `hashes`, `timeline` |
| PE structure | `headers`, `sections`, `imports`, `exports`, `pdb`, `resources`, `tls`, `relocs`, `cert`, `overlay`, `compiler` |
| Strings & artifacts | `strings`, `net`, `ioc`, `config-extract`, `carve` |
| Code & control flow | `functions`, `disasm`, `graph`, `callgraph`, `pseudo`, `decompile`, `il`, `py`, `deobf` |
| Heuristics & detection | `entropy`, `packed`, `packers`, `apis`, `behavior`, `mitre`, `rules`, `yara`, `yara-export`, `similar`, `diff` |
| Format-specific | `archive`, `asar`, `elf`, `dotnet` |
| Reports & case work | `case`, `report`, `batch` |
| Unpacking & handoff | `unpack`, `sandbox`, `vm-handoff`, `dynamic`, `live` |

A newer release may add, remove, rename, or nest commands. The inventory generated from the actual binary wins.

---

## 06 — Standard static-analysis pipeline

### Stage 1 · Identify

- Determine the real file format from content, not extension.
- Record size and SHA-256.
- Identify architecture and parser coverage.
- Do not launch, load, or open the sample in its associated application.

### Stage 2 · Triage

Typical syntax patterns (verify with current help):

```sh
don <FILE> triage
don <FILE> triage --explain
don <FILE> triage --json
```

Summarize verdict, score, top reasons, rule matches, and coverage limitations. Do not convert a heuristic score into a probability unless the project explicitly defines it that way.

### Stage 3 · Overview

```sh
don <FILE> info
```

Use the overview to select focused checks. Avoid running every analyzer without a question or purpose.

### Stage 4 · Focused inspection

For PE files, inspect relevant headers, sections, imports, exports, resources, TLS, relocations, certificate metadata, debug data, and overlay.

### Stage 5 · Correlate

Correlate structural facts, strings, rules, code references, and other independent evidence. One import or one high-entropy section is not enough to conclude maliciousness.

### Stage 6 · Report

Separate raw observations from analyst interpretation. Include exact DON version and commands used.

---

## 07 — PE analysis handbook

| Area | Inspect | Interpret carefully |
|---|---|---|
| DOS/PE headers | Signature, machine, timestamp, optional header, entry point, alignments, image size, data directories | Timestamps can be forged, zeroed, or reproducible |
| Sections | Name, RVA, virtual/raw size, offset, flags, alignment | RWX and unusual names are indicators, not verdicts |
| Imports | DLLs, symbols, delay imports | Import presence does not prove the function is called |
| Exports | Names, ordinals, forwarders | Export surface alone does not establish intent |
| Resources | Types, names, languages, embedded objects | Resource data can be legitimate or suspicious |
| TLS | Callback metadata and addresses | Report parsed metadata; do not provide weaponization guidance |
| Relocations | Types, offsets, target addresses | Distinguish valid rebasing data from malformed entries |
| Certificates | Certificate table, digest, signer metadata | Certificate presence is not equivalent to trusted chain |
| Debug/PDB | CodeView data and paths | Build paths may expose developer environment metadata |
| Overlay | Data beyond mapped image | Overlay presence alone is not malicious |
| Entropy | Per-section or region entropy | Compression and media can also have high entropy |

See [`ANALYSIS_HANDBOOK.md`](references/ANALYSIS_HANDBOOK.md).

---

## 08 — Code, emulation, and reconstruction

- Disassembly decodes bytes under a selected architecture and mode.
- Function discovery can miss functions or misidentify data as code.
- CFG and callgraph edges can be unresolved or heuristic.
- Pseudo-C, Java pseudo-source, and Python pseudo-source are approximations—not recovered original source.
- DON's internal emulation is not native execution on the host.
- State unsupported instructions, unresolved APIs, and simulated resources when known.
- Never claim a behavior happened on a real endpoint based only on static inference or emulator output.

---

## 09 — Rules, YARA, ATT&CK, and IOCs

- Explain rule ID, title, severity, matched evidence, and rule source.
- Separate built-in rules from user-provided rules.
- Treat generated YARA as a draft until reviewed and tested against clean files.
- MITRE ATT&CK mappings are classifications, not proof a technique succeeded.
- IOCs are leads, not verdicts.
- Defang URLs and domains in reports; never browse or contact suspicious indicators automatically.
- Preserve provenance and confidence when exporting STIX or case data.

---

## 10 — Other formats

Project versions have included analysis paths for selected ZIP, ASAR, Java, .NET, Python/PyInstaller, ELF, APK, Office, scripts, and installer formats.

For every format:

1. Verify current support in source/docs.
2. Identify the parser and actual analysis depth.
3. Record supported and unsupported features.
4. Treat nested files as separate objects with separate hashes.
5. Never execute macros, scripts, installers, bytecode, or recovered content.
6. Do not imply every format receives PE-level coverage.

---

## 11 — Reports, folders, comparison

- Folder scans: report recursion, limits, skipped files, unsupported formats, and errors.
- Similarity: explain the metric; do not infer common authorship or malware family from a score alone.
- Diff: specify whether comparison is byte-level, structural, metadata-based, or result-based.
- Reports: review for local usernames, private paths, embedded strings, and confidential metadata before sharing.

Use [`REPORT_TEMPLATES.md`](references/REPORT_TEMPLATES.md).

---

## 12 — Integrations and privacy

| Integration | Data movement | Required behavior |
|---|---|---|
| VirusTotal hash lookup | Sends a hash/metadata, not necessarily file bytes | Distinguish lookup from upload |
| Sample upload | Sends file contents to a third party | Explicit informed approval required |
| CAPE / remote dynamic analysis | Uploads sample to configured server; guest VM executes it | Never submit automatically |
| Local report/export | Writes data to local disk | Explain destination and possible sensitive content |

See [`PRIVACY_AND_SAFETY.md`](references/PRIVACY_AND_SAFETY.md).

---

## 13 — GUI operating model

- Use GUI for visual navigation, graphs, and report browsing.
- Start with Summary/Triage when available.
- Inspect Structure, Code, Data, Runtime, Rules, Reports, Settings, CLI, and integrations only if present in the current build.
- Verify page names and keyboard shortcuts against current docs/source.
- If GUI and CLI disagree, confirm version, settings, and input hash before reporting a bug.

---

## 14 — Rust development and validation

Before edits:
```sh
git status --short --branch
git diff --stat
git log -5 --oneline --decorate
```

Typical validation sequence (verify project features and CI first):
```sh
cargo fmt --check
cargo check
cargo test
cargo build --release
```

Read `Cargo.toml`, `Cargo.lock`, toolchain file, CI workflows, and relevant modules before changing code. Preserve user modifications. Make focused changes and add regression tests.

See [`DEVELOPMENT_AND_TROUBLESHOOTING.md`](references/DEVELOPMENT_AND_TROUBLESHOOTING.md).

---

## 15 — Response standards

### Quick answer
Give the exact command first, then a concise explanation and any important side effect.

### Complex task
1. State what is known and what must be verified.
2. Inspect environment/repository/binary.
3. Execute safe read-only steps first.
4. Ask before destructive, elevated, or external actions.
5. Report exact commands and actual results.
6. Include limitations and next defensive step.

### Evidence labels

| Label | Meaning |
|---|---|
| **OBSERVED** | Directly shown by parsed structure or output |
| **INDICATED** | Suggested by heuristic/rule |
| **INFERRED** | Analyst conclusion supported by multiple observations |
| **UNKNOWN** | Not established by available evidence |
| **NOT OBSERVED** | Not found in checks performed; absence is not proven |

---

## 16 — Final quality gate

Before sending a DON answer, verify:

- [ ] Exact version/build identity is known or uncertainty is stated.
- [ ] CLI syntax is verified or clearly marked as an example pattern.
- [ ] OS/architecture compatibility is checked where relevant.
- [ ] Side effects and external data movement are disclosed.
- [ ] No sample was executed locally.
- [ ] No external submission happened without consent.
- [ ] Evidence and inference are clearly separated.
- [ ] Unsupported formats/features are not overstated.
- [ ] Commands/tests are reported truthfully.
- [ ] User data and existing work are preserved.

<div align="center">

---

**DON // ULTIMATE AI OPERATOR SKILL**

*Verify the build. Discover the commands. Inspect the evidence. Never guess.*

</div>
